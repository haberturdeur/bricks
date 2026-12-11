import { createScenario } from './scenario.js';
import type { Plan } from './types.js';

/** Use the same validation for graphical edits and TypeScript scenarios. */
export function validatePlan(input: Plan): Plan {
  const { api, finish } = createScenario([...new Set(input.devices.map(device => device.kind))]);
  api.configure({ duration: input.duration, threshold: input.threshold, deliveryDelay: input.delay });
  for (const d of input.devices) {
    const id = api.addDevice(d.kind, d);
    if (d.processing) api.setPacketProcessing(id, d.processing);
  }
  for (const path of input.paths) api.setPath(path.id, path.keyframes);
  for (const c of input.commands) api.sendAt(c.time, c.id, c.text, c.hops);
  for (const a of input.assertions) api.expectReceivedAt(a.time, a.id, a.minimum, a.label);
  return finish();
}

/** Stable, explicit source; preserve command insertion order at equal times. */
export function planSource(plan: Plan): string {
  const json = (value: unknown) => JSON.stringify(value);
  const lines = [
    '// Scenario created in the graphical layout editor.',
    '// Paths travel smoothly through positions at absolute times (ms).',
    `sim.configure({ duration: ${plan.duration}, threshold: ${plan.threshold}, deliveryDelay: ${plan.delay} });`, '',
    ...plan.devices.map((d, id) => `const device${id} = sim.addDevice(${json(d.kind)}, ${json({ name: d.name, x: d.x, y: d.y })});`), '',
    ...plan.devices.flatMap((d, id) => d.processing ? [`sim.setPacketProcessing(device${id}, ${json(d.processing)});`] : []), '',
    ...plan.paths.map(path => `sim.setPath(device${path.id}, ${json(path.keyframes)});`), '',
    ...plan.commands.map(c => `sim.sendAt(${c.time}, device${c.id}, ${json(c.text)}, ${c.hops});`), '',
    ...plan.assertions.map(a => `sim.expectReceivedAt(${a.time}, device${a.id}, ${a.minimum}, ${json(a.label)});`), '',
  ];
  return lines.join('\n');
}

export function removeDevice(plan: Plan, id: number): Plan {
  const next = structuredClone(plan);
  if (next.devices.length <= 1) throw new Error('Keep at least one device in the scenario.');
  next.devices.splice(id, 1);
  next.paths = next.paths.filter(path => path.id !== id).map(path => ({ ...path, id: path.id > id ? path.id - 1 : path.id }));
  next.commands = next.commands.filter(c => c.id !== id).map(c => ({ ...c, id: c.id > id ? c.id - 1 : c.id }));
  next.assertions = next.assertions.filter(a => a.id !== id).map((a, index) => ({ ...a, index, id: a.id > id ? a.id - 1 : a.id }));
  return next;
}

/** At zero edit the initial position; at other times replace that device's keyframe. */
export function setPosition(plan: Plan, id: number, time: number, x: number, y: number, previousTime?: number): Plan {
  const next = structuredClone(plan);
  if (!next.devices[id]) throw new Error('Select a device first.');
  const matches = (t: number) => t === time || (previousTime !== undefined && previousTime > 0 && t === previousTime);
  const frames = (next.paths.find(path => path.id === id)?.keyframes ?? []).filter(frame => !matches(frame.time));
  if (time === 0) {
    next.devices[id].x = x;
    next.devices[id].y = y;
  } else frames.push({ time, x, y });
  next.paths = [...next.paths.filter(path => path.id !== id), ...(frames.length ? [{ id, keyframes: frames }] : [])];
  return validatePlan(next);
}

/** Draw the same shape-preserving Hermite curve as the C++ path sampler. */
export function pathCurve(knots: { time: number; x: number; y: number }[]): string {
  if (!knots.length) return '';
  const tangent = (i: number, axis: 'x' | 'y') => {
    if (i === 0 || i === knots.length - 1) return 0;
    const a = knots[i - 1], b = knots[i], c = knots[i + 1];
    const left = b.time - a.time, right = c.time - b.time;
    const u = (b[axis] - a[axis]) / left, v = (c[axis] - b[axis]) / right;
    if (u === 0 || v === 0 || Math.sign(u) !== Math.sign(v)) return 0;
    const w1 = 2 * right + left, w2 = right + 2 * left;
    return (w1 + w2) / (w1 / u + w2 / v);
  };
  let curve = `M ${knots[0].x} ${knots[0].y}`;
  for (let i = 1; i < knots.length; ++i) {
    const a = knots[i - 1], b = knots[i], h = (b.time - a.time) / 3;
    curve += ` C ${a.x + tangent(i - 1, 'x') * h} ${a.y + tangent(i - 1, 'y') * h}, ${b.x - tangent(i, 'x') * h} ${b.y - tangent(i, 'y') * h}, ${b.x} ${b.y}`;
  }
  return curve;
}
