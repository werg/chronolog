declare const isPublic: unique symbol

/**
 * The hash of content that the service may hear of: `PrivateContent.askable` found that it knows the name already, or whoever calls says why it does. Asked for any
 * other, the service would learn which known content a private domain holds. So whatever names content to a service takes these, and a plain string fails to compile.
 */
export type PublicName = string & { readonly [isPublic]: true }

/** Only for what stands in the clear anyway: say why where you call it. */
export const publicNames = (hashes: readonly string[]): readonly PublicName[] => hashes as readonly PublicName[]
