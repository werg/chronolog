/**
 * A gateway has one key for each UTC day. Which day it is follows from the clock alone: a gateway can't pick the day, so two
 * keys for one day are two signed statements that contradict each other.
 */
export const EPOCH_MS = 24 * 60 * 60 * 1000
/** How far apart two clocks may be, and how long a request may be on its way. */
export const SKEW_MS = 5 * 60 * 1000

export const epochAt = (now: number): number => Math.floor(now / EPOCH_MS)
/** From a day before, so that the next key can be read and compared ahead, until the last request of the day has come in. */
export const isLiveEpoch = (epoch: number, now: number): boolean =>
  Number.isSafeInteger(epoch) && now >= (epoch - 1) * EPOCH_MS && now < (epoch + 1) * EPOCH_MS + SKEW_MS
/** The first day whose key is still needed. */
export const firstLiveEpoch = (now: number): number => epochAt(now - SKEW_MS)
/** RFC 9458 has one byte for the name of a key. */
export const epochKeyId = (epoch: number): number => epoch & 0xff
