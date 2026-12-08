/**
 * KYA-OS Entity Card: what a W3C Bitstring Status List v1.0 entry (§2.1) says of the status it
 * names, read by one rule for the schema that admits an entry and for every checker that reads one.
 */

import * as z from 'zod';
import { isNumberWithin } from '../utils/number-option.js';

/** The messages of an entry (§2.1): a list of `{ status, message }` pairs of text, each of which may say more. */
export const StatusMessagesSchema = z.array(z.looseObject({ status: z.string(), message: z.string() }));

/**
 * How many bits the status of an entry takes: its `statusSize`, a whole number from one, or one
 * when it states none. An entry that gives messages ({@link StatusMessagesSchema}) gives one for
 * each status its bits can hold, and an entry of more than one bit gives them. `undefined` for an
 * entry that breaks either rule: it says nothing that can be read. The messages bound the size, as
 * no list of them is as long as the statuses of a thousand bits.
 */
export function statusSizeOf(entry: { statusSize?: unknown; statusMessage?: unknown }): number | undefined {
  const { statusSize = 1, statusMessage } = entry;
  if (!isNumberWithin(statusSize, { least: 1, whole: true })) return undefined;
  if (statusMessage === undefined) return statusSize === 1 ? statusSize : undefined;
  const messages = StatusMessagesSchema.safeParse(statusMessage);
  return messages.success && messages.data.length === 2 ** statusSize ? statusSize : undefined;
}
