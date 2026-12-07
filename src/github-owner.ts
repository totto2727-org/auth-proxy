import { Array, String } from 'effect'

const startIndex = 0
const wildcardSuffixLength = 1

export const defaultGitHubAllowedOwners: string[] = ['totto2727', 'totto2727-*']

export const matchesOwnerPattern = (owner: string, pattern: string): boolean => {
  const normalizedOwner = String.toLowerCase(String.trim(owner))
  const normalizedPattern = String.toLowerCase(String.trim(pattern))
  if (String.isEmpty(normalizedOwner) || String.isEmpty(normalizedPattern)) {
    return false
  }
  if (String.endsWith('*')(normalizedPattern)) {
    const prefix = String.slice(startIndex, normalizedPattern.length - wildcardSuffixLength)(normalizedPattern)
    return String.startsWith(prefix)(normalizedOwner) && normalizedOwner.length > prefix.length
  }
  return normalizedOwner === normalizedPattern
}

export const isAllowedGitHubOwner = (owner: string, allowedPatterns: string[]): boolean =>
  Array.some(allowedPatterns, (pattern) => matchesOwnerPattern(owner, pattern))
