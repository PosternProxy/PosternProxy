import { expect, test } from '@playwright/test'
import { absoluteBudgets, budgetViolations, handlesPerThread, metrics, minimumSlopeSamples, resourceGrowth, slopeBudgets, type Sample } from './soak/resources'

const base = { rssBytes: 50_000_000, liveBytes: 5_000_000, handles: 200, threadHandles: 20, heapBytes: 9_000_000, domNodes: 800 }

function series(count: number, vary: (sample: Sample, index: number) => void): Sample[] {
  return Array.from({ length: count }, (_, index) => {
    const sample = { cycle: index + 3, seconds: index * 30, controllerPid: 100, ...base }
    vary(sample, index)
    return sample
  })
}

test('bounded noise passes the resource checks', () => {
  const samples = series(60, (sample, index) => {
    sample.rssBytes += (index % 5) * 500_000
    sample.handles += index % 3
  })
  expect(budgetViolations(resourceGrowth(samples))).toEqual([])
})

for (const metric of metrics) {
  test(`a slow ${metric} leak under the absolute budget fails the slope check`, () => {
    const samples = series(minimumSlopeSamples[metric], (sample, index) => { sample[metric] += index * slopeBudgets[metric] * 1.2 })
    const growth = resourceGrowth(samples)
    expect(growth.find((entry) => entry.metric === metric)!.absolute).toBeLessThan(absoluteBudgets[metric])
    expect(budgetViolations(growth)).toHaveLength(1)
  })
}

test('a short run reports but does not enforce the slope', () => {
  const samples = series(minimumSlopeSamples.domNodes - 1, (sample, index) => { sample.domNodes += index * 20 })
  expect(budgetViolations(resourceGrowth(samples))).toEqual([])
})

test('a live memory leak is caught before the RSS slope is enforced', () => {
  const samples = series(37, (sample, index) => {
    const leaked = index * slopeBudgets.liveBytes * 1.2
    sample.liveBytes += leaked
    sample.rssBytes += leaked
  })
  expect(budgetViolations(resourceGrowth(samples))).toEqual([expect.stringMatching(/^liveBytes slope /)])
})

test('controller growth is measured within the current process', () => {
  const samples = series(50, (sample, index) => {
    if (index < 20) { sample.controllerPid = 99; sample.rssBytes += 90_000_000 }
  })
  const rss = resourceGrowth(samples).find((entry) => entry.metric === 'rssBytes')!
  expect(rss).toMatchObject({ samples: 30, absolute: 0, slopePerCycle: 0 })
})

test('handles that come with new runtime threads do not count toward the slope', () => {
  const samples = series(37, (sample, index) => {
    const threads = Math.floor(index / 5)
    sample.threadHandles += threads
    sample.handles += threads * handlesPerThread
  })
  const handles = resourceGrowth(samples).find((entry) => entry.metric === 'handles')!
  expect(handles.absolute).toBe(7 * handlesPerThread)
  expect(handles.slopePerCycle).toBeCloseTo(0)
  expect(budgetViolations(resourceGrowth(samples))).toEqual([])
})

test('a handle leak still fails while runtime threads are growing', () => {
  const samples = series(37, (sample, index) => {
    const threads = Math.floor(index / 5)
    sample.threadHandles += threads
    sample.handles += threads * handlesPerThread + Math.floor(index * slopeBudgets.handles * 1.4)
  })
  expect(budgetViolations(resourceGrowth(samples))).toEqual([expect.stringMatching(/^handles slope /)])
})

test('thread growth still counts toward the absolute handle budget', () => {
  const samples = series(37, (sample, index) => {
    sample.threadHandles += index
    sample.handles += index * handlesPerThread
  })
  expect(budgetViolations(resourceGrowth(samples))).toEqual([expect.stringMatching(/^handles absolute growth /)])
})
