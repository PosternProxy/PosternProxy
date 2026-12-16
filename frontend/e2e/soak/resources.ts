export type Sample = {
  cycle: number; seconds: number; controllerPid: number
  rssBytes: number; handles: number; threadHandles: number; heapBytes: number; domNodes: number; liveBytes: number
  handleTypes?: Record<string, number>
}

export const metrics = ['rssBytes', 'liveBytes', 'handles', 'heapBytes', 'domNodes'] as const
export type Metric = typeof metrics[number]
export type Growth = { metric: Metric; samples: number; absolute: number; slopePerCycle: number; slopeEnforced: boolean }

export const absoluteBudgets: Record<Metric, number> = {
  rssBytes: 64 * 1024 * 1024, liveBytes: 32 * 1024 * 1024, handles: 64, heapBytes: 32 * 1024 * 1024, domNodes: 2000,
}
// Growth per settled cycle. A fit over fewer points than minimumSlopeSamples is
// dominated by sampling noise, so short runs report the slope without enforcing it.
export const slopeBudgets: Record<Metric, number> = {
  rssBytes: 128 * 1024, liveBytes: 128 * 1024, handles: 0.5, heapBytes: 32 * 1024, domNodes: 5,
}
// RSS climbs for roughly half an hour after a restart and swings by megabytes with
// collector headroom, so it needs a longer series than live Go memory.
export const minimumSlopeSamples: Record<Metric, number> = {
  rssBytes: 60, liveBytes: 20, handles: 20, heapBytes: 20, domNodes: 20,
}

// On Windows a Go process gains handles with each runtime thread (timers, wait
// packets, events and the thread itself) and keeps idle threads, so handles step
// up while the thread pool warms after a restart. Measured growth is four handles
// per thread-type handle, though a thread can account for two of those. The handle
// slope leaves them out; the absolute budget still counts every handle. Elsewhere threads hold no
// descriptors and threadHandles is 0.
export const handlesPerThread = 4

function slopeValue(sample: Sample, metric: Metric): number {
  return metric === 'handles' ? sample.handles - handlesPerThread * sample.threadHandles : sample[metric]
}

const controllerMetrics: readonly Metric[] = ['rssBytes', 'liveBytes', 'handles']

export function linearSlope(points: [number, number][]): number {
  if (points.length < 2) return 0
  const meanX = points.reduce((sum, [x]) => sum + x, 0) / points.length
  const meanY = points.reduce((sum, [, y]) => sum + y, 0) / points.length
  let covariance = 0
  let variance = 0
  for (const [x, y] of points) {
    covariance += (x - meanX) * (y - meanY)
    variance += (x - meanX) ** 2
  }
  return variance === 0 ? 0 : covariance / variance
}

function median(values: number[]) {
  return [...values].sort((a, b) => a - b)[Math.floor(values.length / 2)]!
}

// Controller measurements are only comparable within one process, so they cover
// the samples taken since the last controller restart.
export function resourceGrowth(samples: Sample[]): Growth[] {
  const currentPid = samples.at(-1)?.controllerPid
  return metrics.map((metric) => {
    const series = controllerMetrics.includes(metric) ? samples.filter((entry) => entry.controllerPid === currentPid) : samples
    return {
      metric,
      samples: series.length,
      absolute: series.length ? median(series.slice(-3).map((entry) => entry[metric])) - series[0]![metric] : 0,
      slopePerCycle: linearSlope(series.map((entry) => [entry.cycle, slopeValue(entry, metric)])),
      slopeEnforced: series.length >= minimumSlopeSamples[metric],
    }
  })
}

export function budgetViolations(growth: Growth[]): string[] {
  return growth.flatMap((entry) => {
    const violations: string[] = []
    if (entry.absolute > absoluteBudgets[entry.metric]) violations.push(`${entry.metric} absolute growth ${entry.absolute}`)
    if (entry.slopeEnforced && entry.slopePerCycle > slopeBudgets[entry.metric]) {
      violations.push(`${entry.metric} slope ${entry.slopePerCycle} per cycle`)
    }
    return violations
  })
}
