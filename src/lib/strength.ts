/**
 * Password strength for the item editor, estimated with zxcvbn-ts in the browser. The estimator and its dictionaries
 * are a few hundred kB, so they are imported only when the editor first asks for an estimate. Nothing is sent anywhere:
 * there is no breach check, because that would mean a third-party host.
 */

export type StrengthLevel = "weak" | "fair" | "good" | "strong"

export const strengthLabels: Record<StrengthLevel, string> = {
  weak: "Weak",
  fair: "Fair",
  good: "Good",
  strong: "Strong",
}

/** How many of the meter's four segments a level fills. */
export const strengthSegments: Record<StrengthLevel, number> = { weak: 1, fair: 2, good: 3, strong: 4 }

/** zxcvbn's score (0–4) on the meter's four levels: 0 and 1 are both weak. */
export function levelFromScore(score: number): StrengthLevel {
  if (score >= 4) return "strong"
  if (score === 3) return "good"
  if (score === 2) return "fair"
  return "weak"
}

type Estimator = (password: string, userInputs: string[]) => number

let estimator: Promise<Estimator> | null = null

/** Loads the estimator (once). Call it when the editor opens, so the first estimate is quick. */
export function loadStrengthEstimator(): Promise<Estimator> {
  estimator ??= (async () => {
    const [{ ZxcvbnFactory }, common] = await Promise.all([
      import("@zxcvbn-ts/core"),
      import("@zxcvbn-ts/language-common"),
    ])
    const zxcvbn = new ZxcvbnFactory({
      dictionary: { ...common.dictionary },
      graphs: common.adjacencyGraphs,
    })
    return (password, userInputs) => zxcvbn.check(password, userInputs).score
  })()
  estimator.catch(() => {
    estimator = null
  })
  return estimator
}

/**
 * The level of a password. `userInputs` are words that make a password weaker when it contains them (the item's
 * name, username and websites); they are only compared in memory.
 */
export async function estimateStrength(password: string, userInputs: string[] = []): Promise<StrengthLevel> {
  const check = await loadStrengthEstimator()
  // zxcvbn's cost grows with the length; past 100 characters the score is "strong" anyway.
  return levelFromScore(check(password.slice(0, 100), userInputs.filter(Boolean)))
}
