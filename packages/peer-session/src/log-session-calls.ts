/**
 * A session's calls that its parts answer. Each part says which of its members the session has too (`…Calls`); `passOn`
 * puts them on the session's class, by name, so that no line per call says it again. A call may come through a wrapper of the
 * session (`Proxy`, `Object.create`) where `partsOf` reads the parts from one.
 */

/** By each name: 1 for what is called, 0 for a value that is read, and set, at the part. */
type Named<Calls> = { readonly [Name in keyof Calls]-?: Calls[Name] extends (...args: never) => unknown ? 1 : 0 }

interface Passing<Parts, Passed> {
  /** The names of one part. All of `Calls`, and each as what it is. */
  of<Calls>(partOf: (parts: Parts) => Calls, names: Named<Calls>): Passing<Parts, Passed & Calls>
  /** What is passed on, for the type alone: a part that is left out does not compile. */
  readonly passed?: Passed
}

/** Put on `prototype` every call of `Calls`, each at the part `each` names for it. */
export function passOn<Calls, Session extends object, Parts>(prototype: Session, partsOf: (session: Session) => Parts, each: (pass: Passing<Parts, unknown>) => Passing<Parts, Calls>): void {
  const pass = {
    of(partOf: (parts: Parts) => unknown, names: Readonly<Record<string, 0 | 1>>) {
      for (const [name, called] of Object.entries(names)) {
        const at = (session: Session) => partOf(partsOf(session)) as Record<string, unknown>
        Object.defineProperty(prototype, name, called === 1
          ? { configurable: true, writable: true, value(this: Session, ...args: unknown[]) { return (at(this) as Record<string, (...args: unknown[]) => unknown>)[name]!(...args) } }
          : { configurable: true, get(this: Session) { return at(this)[name] }, set(this: Session, value: unknown) { at(this)[name] = value } })
      }
      return pass
    },
  }
  each(pass as Passing<Parts, unknown>)
}
