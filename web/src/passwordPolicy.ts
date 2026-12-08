/**
 * Password policy, as specified:
 *   - minimum 8 characters
 *   - characters from at least 3 of the following 4 classes:
 *       upper case, lower case, numerals, non-alphanumeric
 *
 * Individual systems may enforce something stricter. This is the floor, not
 * the ceiling, so the real implementation must also surface per-platform
 * rejections rather than assuming a password that passes here will be accepted.
 */

export const MIN_LENGTH = 8;
export const REQUIRED_CLASSES = 3;

export interface CharacterClass {
  id: 'upper' | 'lower' | 'digit' | 'special';
  label: string;
  examples: string;
  test: (value: string) => boolean;
}

export const CHARACTER_CLASSES: CharacterClass[] = [
  {
    id: 'upper',
    label: 'Upper case letters',
    examples: 'A, B, C … Z',
    test: (v) => /[A-Z]/.test(v),
  },
  {
    id: 'lower',
    label: 'Lower case letters',
    examples: 'a, b, c … z',
    test: (v) => /[a-z]/.test(v),
  },
  {
    id: 'digit',
    label: 'Numerals',
    examples: '0, 1, 2 … 9',
    test: (v) => /[0-9]/.test(v),
  },
  {
    id: 'special',
    label: 'Non-alphanumeric characters',
    examples: `! @ # $ % ^ & * ( ) _ + - { } | ~ ' < > , . ? ; "`,
    test: (v) => /[^A-Za-z0-9]/.test(v),
  },
];

export interface PolicyResult {
  value: string;
  lengthOk: boolean;
  classesMet: CharacterClass['id'][];
  classCountOk: boolean;
  valid: boolean;
  /** 0–4, for the strength indicator only. Not part of the policy. */
  strength: number;
  strengthLabel: string;
}

export function evaluatePassword(value: string): PolicyResult {
  const lengthOk = value.length >= MIN_LENGTH;
  const classesMet = CHARACTER_CLASSES.filter((c) => c.test(value)).map((c) => c.id);
  const classCountOk = classesMet.length >= REQUIRED_CLASSES;
  const valid = lengthOk && classCountOk;

  // Indicative only: length beyond the minimum plus class variety.
  let strength = 0;
  if (value.length >= MIN_LENGTH) strength += 1;
  if (value.length >= 12) strength += 1;
  if (classesMet.length >= 3) strength += 1;
  if (classesMet.length === 4 && value.length >= 16) strength += 1;

  const strengthLabel = !valid
    ? 'Does not meet policy'
    : ['Weak', 'Acceptable', 'Good', 'Strong', 'Strong'][strength];

  return {
    value,
    lengthOk,
    classesMet,
    classCountOk,
    valid,
    strength,
    strengthLabel,
  };
}

const UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ'; // no I or O
const LOWER = 'abcdefghijkmnopqrstuvwxyz'; // no l
const DIGIT = '23456789'; // no 0 or 1
const SPECIAL = '!@#$%^&*()_+-{}|~<>?;';

/**
 * Generates a 16-character password containing all four classes.
 *
 * Ambiguous characters (I, l, O, 0, 1) are excluded because this password is
 * read aloud or typed by hand at least once. Uses crypto randomness, not
 * Math.random.
 */
export function generatePassword(length = 16): string {
  const pools = [UPPER, LOWER, DIGIT, SPECIAL];
  const all = pools.join('');
  const bytes = new Uint32Array(length);
  crypto.getRandomValues(bytes);

  // Guarantee one character from each class, then fill the remainder.
  const chars: string[] = pools.map((pool, i) => pool[bytes[i] % pool.length]);
  for (let i = pools.length; i < length; i += 1) {
    chars.push(all[bytes[i] % all.length]);
  }

  // Shuffle so the guaranteed characters are not always in the first positions.
  const shuffle = new Uint32Array(chars.length);
  crypto.getRandomValues(shuffle);
  for (let i = chars.length - 1; i > 0; i -= 1) {
    const j = shuffle[i] % (i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }

  return chars.join('');
}
