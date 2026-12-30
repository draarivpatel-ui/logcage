// Compile-time assertion helpers shared by the TypeScript fixtures.
// This is a global script (no import or export), so it needs no dependency.

/** Resolves to true only when A and B are the identical type. */
type Equal<A, B> =
  (<T>() => T extends A ? 1 : 2) extends (<T>() => T extends B ? 1 : 2) ? true : false;

/** Fails to compile unless the argument is the literal type true. */
declare function assertType<T extends true>(): void;
