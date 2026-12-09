export const objectiveLimit = 8192;

export function objectiveLength(value: string): number {
  let length = 0;
  for (const _ of value) length++;
  return length;
}

export function objectiveTooLong(value: string): boolean {
  return value.length > objectiveLimit * 2 || objectiveLength(value) > objectiveLimit;
}
