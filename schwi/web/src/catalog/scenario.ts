import type { DeviceKind, Plan, PacketProcessing } from './types.js';

export const declarations = `
type DeviceKind = string;
type DeviceId = number;
interface Position { x: number; y: number }
/** Build a deterministic scenario. All times are absolute milliseconds. */
declare const sim: {
  /** Maximum duration is 60000 ms. RSSI = -30 - distance. */
  configure(options: { duration?: number; threshold?: number; deliveryDelay?: number }): void;
  /** Choose a device class compiled into WASM. Maximum 32 devices. */
  addDevice(kind: DeviceKind, options: Position & { name?: string }): DeviceId;
  /** Configure this device's receive queue; times in ms. Capacity includes the packet in service; null is unbounded. */
  setPacketProcessing(device: DeviceId, options: { arrivalDelay?: number; serviceTime?: number; capacity?: number | null }): void;
  /** Smooth eased travel between timed positions (ms); stops after the last. */
  setPath(device: DeviceId, keyframes: { time: number; x: number; y: number }[]): void;
  /** Send a UTF-8 message; relays deduplicate and forward it up to hops times. */
  sendAt(time: number, device: DeviceId, text: string, hops?: number): void;
  /** Check cumulative unique messages at this exact time. */
  expectReceivedAt(time: number, device: DeviceId, minimum: number, label?: string): void;
};
`;

export function createScenario(deviceKinds: readonly string[] = ['beacon', 'relay', 'receiver']) {
  const plan: Plan = { duration: 10000, threshold: -65, delay: 20, devices: [], paths: [], commands: [], assertions: [] };
  const finite = (value: number, min: number, max: number, name: string) => {
    if (typeof value !== 'number' || !Number.isFinite(value) || value < min || value > max)
      throw new Error(`${name} must be between ${min} and ${max}`);
    return value;
  };
  const position = (p: { x: number; y: number }) => ({ x: finite(p.x, -10000, 10000, 'x'), y: finite(p.y, -10000, 10000, 'y') });
  const id = (value: number) => {
    finite(value, 0, plan.devices.length - 1, 'Device ID');
    if (!Number.isInteger(value)) throw new Error('Device ID must be an integer');
    return value;
  };
  const time = (value: number) => finite(value, 0, 60000, 'Time');
  const api = Object.freeze({
    configure(options: { duration?: number; threshold?: number; deliveryDelay?: number }) {
      if (options.duration !== undefined) plan.duration = finite(options.duration, 1, 60000, 'Duration');
      if (options.threshold !== undefined) plan.threshold = finite(options.threshold, -150, -30, 'Threshold');
      if (options.deliveryDelay !== undefined) plan.delay = finite(options.deliveryDelay, 0.1, 1000, 'Delivery delay');
    },
    addDevice(kind: DeviceKind, options: { x: number; y: number; name?: string }) {
      if (!deviceKinds.includes(kind)) throw new Error(`Unknown device class: ${kind}`);
      if (plan.devices.length >= 32) throw new Error('Maximum 32 devices');
      const name = options.name ?? `${kind} ${plan.devices.length + 1}`;
      if (typeof name !== 'string' || name.length > 80) throw new Error('Name must be a string of at most 80 characters');
      plan.devices.push({ kind, name, ...position(options) });
      return plan.devices.length - 1;
    },
    setPacketProcessing(device: number, options: Partial<PacketProcessing>) {
      const target = id(device);
      const arrivalDelay = finite(options.arrivalDelay ?? 0, 0, 60000, 'Arrival delay');
      const serviceTime = finite(options.serviceTime ?? 0, 0, 60000, 'Service time');
      const capacity = options.capacity ?? null;
      if (capacity !== null) {
        finite(capacity, 0, 65536, 'Queue capacity');
        if (!Number.isInteger(capacity)) throw new Error('Queue capacity must be an integer or null');
      }
      plan.devices[target].processing = { arrivalDelay, serviceTime, capacity };
    },
    setPath(device: number, keyframes: { time: number; x: number; y: number }[]) {
      const target = id(device);
      if (!Array.isArray(keyframes) || keyframes.length > 2048) throw new Error('A path supports at most 2048 keyframes');
      const frames = keyframes.map(frame => ({ time: time(frame.time), ...position(frame) })).sort((a, b) => a.time - b.time);
      if (frames.some((frame, i) => i > 0 && frame.time === frames[i - 1].time)) throw new Error('Keyframe times must be unique for each device');
      const otherPaths = plan.paths.filter(path => path.id !== target);
      if (otherPaths.reduce((n, path) => n + path.keyframes.length, frames.length) > 2048) throw new Error('Maximum 2048 movement keyframes');
      if (frames[0]?.time === 0) {
        plan.devices[target].x = frames[0].x;
        plan.devices[target].y = frames[0].y;
        frames.shift();
      }
      plan.paths = [...otherPaths, ...(frames.length ? [{ id: target, keyframes: frames }] : [])];
    },
    sendAt(at: number, device: number, text: string, hops = 4) {
      if (plan.commands.length >= 2048) throw new Error('Maximum 2048 scheduled commands');
      if (typeof text !== 'string' || new TextEncoder().encode(text).length > 1024) throw new Error('Messages must contain at most 1024 UTF-8 bytes');
      finite(hops, 0, 8, 'Hops');
      if (!Number.isInteger(hops)) throw new Error('Hops must be an integer');
      plan.commands.push({ kind: 'send', time: time(at), id: id(device), text, hops });
    },
    expectReceivedAt(at: number, device: number, minimum: number, label = 'Message reception') {
      if (plan.assertions.length >= 100) throw new Error('Maximum 100 checks');
      finite(minimum, 0, 2048, 'Minimum reception count');
      if (!Number.isInteger(minimum)) throw new Error('Minimum reception count must be an integer');
      if (typeof label !== 'string' || label.length > 160) throw new Error('Check label must be at most 160 characters');
      plan.assertions.push({ index: plan.assertions.length, time: time(at), id: id(device), minimum, label });
    },
  });
  return { api, finish() {
    if (!plan.devices.length) throw new Error('Add at least one device');
    if ([...plan.commands, ...plan.assertions, ...plan.paths.flatMap(path => path.keyframes)].some(c => c.time > plan.duration)) throw new Error('A scheduled action or check exceeds the scenario duration');
    return structuredClone(plan);
  } };
}
