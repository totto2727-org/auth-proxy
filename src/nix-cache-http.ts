import { Array, DateTime, Number, Option, Schema, String } from 'effect'

const weakEtagPrefixLength = 2
const emptySize = 0
const minPositiveSuffix = 0
const zeroOffset = 0
const inclusiveRangeAdjustment = 1
const rangeInteger = Schema.decodeUnknownOption(Schema.NumberFromString.check(Schema.isInt()))
const rangeHeaderPattern = /^bytes=(?<start>\d*)-(?<end>\d*)$/u

export interface ByteRange {
  offset: number
  length: number
}

export const matchesEtag = (value: string, etag: string, weak = false): boolean =>
  Array.some(String.split(value, ','), (part) => {
    const tag = String.trim(part)
    const normalized = weak && String.startsWith('W/')(tag) ? String.slice(weakEtagPrefixLength)(tag) : tag
    return tag === '*' || normalized === etag
  })

const dateSeconds = (value: string): Option.Option<number> => Option.map(DateTime.make(value), DateTime.toEpochSeconds)

export const dateAtLeast = (value: string, uploaded: DateTime.Utc): boolean =>
  Option.exists(dateSeconds(value), (seconds) => seconds >= DateTime.toEpochSeconds(uploaded))

export const dateBefore = (value: string, uploaded: DateTime.Utc): boolean =>
  Option.exists(dateSeconds(value), (seconds) => seconds < DateTime.toEpochSeconds(uploaded))

// Effect has no HTTP IMF-fixdate formatter; Date conversion stays isolated to RFC 9110 wire serialization.
export const httpDate = (value: DateTime.Utc): string => DateTime.toDateUtc(value).toUTCString()

export const parseRange = (value: string, size: number): Option.Option<ByteRange> => {
  const match = rangeHeaderPattern.exec(value)
  if (!match || size === emptySize) {
    return Option.none()
  }
  const start = match.groups?.['start'] ?? ''
  const end = match.groups?.['end'] ?? ''
  if (String.isEmpty(start) && !String.isEmpty(end)) {
    const suffix = rangeInteger(end)
    if (Option.isNone(suffix) || suffix.value <= minPositiveSuffix) {
      return Option.none()
    }
    return Option.some({
      length: Number.min(size, suffix.value),
      offset: Number.max(zeroOffset, size - suffix.value),
    })
  }
  const offset = rangeInteger(start)
  const last = String.isEmpty(end) ? Option.some(size - inclusiveRangeAdjustment) : rangeInteger(end)
  if (Option.isNone(offset) || Option.isNone(last) || offset.value >= size || last.value < offset.value) {
    return Option.none()
  }
  return Option.some({
    length: Number.min(last.value, size - inclusiveRangeAdjustment) - offset.value + inclusiveRangeAdjustment,
    offset: offset.value,
  })
}
