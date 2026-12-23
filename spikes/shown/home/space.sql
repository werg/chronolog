-- A Space's side, in a schema of its own. `follower` is the platform; the app's role sees nothing here and calls three functions.
create extension if not exists pgcrypto;
create schema shown;
create table shown.keys (kid text primary key, secret bytea not null);
create table shown.sources (question text primary key, seen_at timestamptz not null, max_age interval not null);
-- all a Space keeps of a role shown to it. `seat` is null if the person did not show who they are in Home
create table shown.passes (question text not null, account text, channel text not null, until timestamptz not null, place bigint not null, seat int,
  primary key (question, channel));
create table shown.uses (question text not null, item text not null, at timestamptz not null default now(), primary key (question, item));

create function shown._signed(p_sig text, p_text text) returns boolean language sql stable security definer set search_path = pg_catalog, shown, public as $$
  select coalesce((select p_sig = kid || '.' || encode(public.hmac(convert_to(p_text, 'UTF8'), secret, 'sha256'), 'hex') from shown.keys where kid = split_part(p_sig, '.', 1)), false)
$$;
-- who this connection speaks for now; signed by the proxy for this very backend
create function shown._who(out account text, out channel text) language plpgsql stable security definer set search_path = pg_catalog, shown as $$
declare v text := current_setting('shown.who', true);
begin
  if v is null or v = '' or not shown._signed(current_setting('shown.who_sig', true), concat_ws(E'\n', 'who-v1', 'pid:' || pg_backend_pid(), v)) then
    raise exception 'SHOWN_WHO: this connection speaks for nobody' using errcode = '42501';
  end if;
  account := v::jsonb ->> 'account';
  channel := v::jsonb ->> 'channel';
end $$;

create function shown.log_can(p_question text) returns boolean language sql stable security definer set search_path = pg_catalog, shown as $$
  select exists (select from shown.passes p join shown.sources s using (question), shown._who() w
    where p.question = p_question and p.channel = w.channel and p.account is not distinct from w.account
      and p.until > clock_timestamp() and s.seen_at + s.max_age > clock_timestamp())
$$;

-- A value of another log, checked by the proxy before the transaction and signed for this connection, account and question.
create function shown.log_value(p_question text, p_arg text, p_once boolean default false) returns jsonb language plpgsql security definer set search_path = pg_catalog, shown as $$
declare e jsonb; w record;
begin
  select * into w from shown._who();
  select x into e from jsonb_array_elements(coalesce(nullif(current_setting('shown.values', true), ''), '[]')::jsonb) x where x ->> 'question' = p_question and x ->> 'arg' = p_arg;
  if e is null then raise exception 'LOG_VALUE_NOT_SHOWN: % %', p_question, p_arg using errcode = 'P0002'; end if;
  if not shown._signed(e ->> 'sig', concat_ws(E'\n', 'value-v1', 'pid:' || pg_backend_pid(), 'account:' || coalesce(length(w.account) || ':' || w.account, '-'), (e - 'sig')::text)) then
    raise exception 'LOG_VALUE_NOT_SIGNED: %', p_question using errcode = '42501';
  end if;
  if (e ->> 'until')::numeric < extract(epoch from clock_timestamp()) * 1000 then raise exception 'LOG_VALUE_TOO_OLD: %', p_question using errcode = '42501'; end if;
  if p_once then
    insert into shown.uses (question, item) values (p_question, e ->> 'item');
  end if;
  return e -> 'value';
end $$;

revoke all on all functions in schema shown from public;
do $$ begin if not exists (select from pg_roles where rolname = 'shown_app') then create role shown_app nologin; end if; end $$;
grant usage on schema shown to shown_app;
grant execute on function shown.log_can(text), shown.log_value(text, text, boolean) to shown_app;

create table public.articles (id int primary key, body text not null);
alter table public.articles enable row level security;
create policy read_all on public.articles for select using (true);
create policy edit on public.articles for update using (shown.log_can('editors'));
grant select, update on public.articles to shown_app;
insert into public.articles values (1, 'first');
create table public.bookings (id text primary key, paid numeric not null);
grant select, insert on public.bookings to shown_app;
