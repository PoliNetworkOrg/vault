/**
 * An error whose message is written for the user (what happened and what to do, no values, no server internals):
 * `errorMessage` shows it as it is. Its own module, with no imports, so any layer can throw one.
 */
export class UserFacingError extends Error {}
