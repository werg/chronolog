import { closesMs, decide, readDecidingRule, tally, voiceShard } from '../../../../authority/src/deciding.ts';

/**
 * Voices on the proposals of a log, for more people than its authority has room for (docs/POWERS.md §5). A rule names the topic where they stand
 * (`votes`), and this is bound right below it, to every name with one more part and with two, with how many it takes as `rule` in the config.
 * Each voter's word stands under a name that says nothing about them, one each, in topics by its first digits, so that a voice changes little. Anybody
 * has a vote counted once it is over.
 *
 * The host says what a vote is about and who speaks: `tx.ballot`. A program of one's own in this place does the same two things: it
 * takes voices however it likes, and writes `outcome` (`passed` or `refused`) into the state of the vote's topic, `<votes>/<vote>`, once.
 */
const no = (code, detail) => ({ ok: false, code: `votes:${code}`, ...(detail === undefined ? {} : { detail }) });
const DIGITS = '0123456789abcdef';
const shards = digits => (digits === 1 ? [...DIGITS] : [...DIGITS].flatMap(a => [...DIGITS].map(b => a + b)));
const isWord = says => says === 'yes' || says === 'no' || says === 'abstain';

export default {
  reduce(state, tx, ctx) {
    const { ballot } = tx, rule = readDecidingRule(ctx.config?.rule), topic = tx.updates[tx.updateIndex].topic;
    if (rule === null) return no('no_rule', 'the config of this program has no `rule`');
    if (ballot === undefined) return no('unknown', 'no such proposal is open');
    // The topic of this vote, below whatever topic the rule names for its voices
    const vote = `${topic.split('/').slice(0, tx.intent === 'voice' ? -2 : -1).join('/')}/${ballot.vote}`;
    const closes = closesMs(rule, ballot.openedMs), over = closes !== null && !ctx.before(ctx.deadline(closes));
    if (tx.intent === 'voice') {
      const { voter } = ballot, says = tx.payload?.says;
      if (voter === null) return no('no_voice', 'only who could vote when the ballot was opened has a voice');
      if (topic !== `${vote}/${voiceShard(voter, ballot.people)}`) return no('elsewhere', 'this voter\'s word stands in another topic');
      if (over) return no('over');
      if (!isWord(says) && !(/^[0-9a-f]{64}$/u.test(says?.for ?? '') && says.for !== voter && Object.keys(says).length === 1)) return no('no_word', 'yes, no, abstain, or { for } another voter');
      return { ok: true, state: { ...state, [voter]: isWord(says) ? says : { for: says.for } } };
    }
    if (tx.intent !== 'count' || topic !== vote) return no('unknown_command');
    if (state?.outcome !== undefined) return no('decided');
    if (closes !== null && !over) return no('open');
    const voices = new Map();
    for (const shard of shards(voiceShard('00', ballot.people).length)) {
      for (const [voter, says] of Object.entries(ctx.topic(`${vote}/${shard}`) ?? {})) voices.set(voter, says);
    }
    const { people, openedMs } = ballot, outcome = decide(rule, { people, openedMs, nowMs: closes ?? tx.authorTimestampMs, voices });
    return outcome === 'open' ? no('open') : { ok: true, state: { outcome, people, ...tally(voices) }, result: outcome };
  },
  query: state => state ?? null,
  describe: () => ({
    commands: [
      { name: 'voice', description: 'Say yes, no or abstain, or whose word counts for one\'s own. The last word counts.', input: { type: 'object', required: ['says'] } },
      { name: 'count', description: 'Count the voices of a vote that is over, or has enough of them.', input: { type: 'object' } },
    ],
  }),
};
