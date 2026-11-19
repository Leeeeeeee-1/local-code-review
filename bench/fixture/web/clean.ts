export function slug(input: string): string {
  return input.trim().toLowerCase().replace(/\s+/g, "-");
}

export function clamp(n: number, lo: number, hi: number): number {
  return Math.min(Math.max(n, lo), hi);
}
