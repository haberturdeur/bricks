export interface PacketProcessing { arrivalDelay: number; serviceTime: number; capacity: number | null }
export interface PacketQueue { arrived: number; started: number; completed: number; overflow: number; waiting: number; outstanding: number; busy: boolean }
export type DeviceKind = string;
export interface Device { id: number; kind: DeviceKind; name: string; x: number; y: number; sent: number; received: number; forwarded: number; processing: PacketProcessing; queue: PacketQueue; messages: string[]; state: unknown }
export interface LogEntry { kind: string; time: number; source: number; target: number; rssi: number; cause: number | null }
export interface Snapshot { time: number; range: number; devices: Device[]; log: LogEntry[] }
export interface ScenarioDevice { kind: DeviceKind; name: string; x: number; y: number; processing?: PacketProcessing }
export interface Keyframe { time: number; x: number; y: number }
export interface MovementPath { id: number; keyframes: Keyframe[] }
export type Command = { kind: 'send'; time: number; id: number; text: string; hops: number };
export interface Assertion { index: number; time: number; id: number; minimum: number; label: string }
export interface Plan { duration: number; threshold: number; delay: number; devices: ScenarioDevice[]; paths: MovementPath[]; commands: Command[]; assertions: Assertion[] }
export interface CheckResult extends Assertion { actual: number; passed: boolean }
export type Request = { type: 'layout'; plan: Plan; time: number } | { type: 'compile'; source: string; moduleUrl: string } | { type: 'seek'; time: number } | { type: 'export' };
export type Response = { type: 'progress'; phase: 'executing' | 'loading-wasm' | 'simulating' } | { type: 'snapshot'; snapshot: Snapshot; plan: Plan; checks: CheckResult[] } | { type: 'error'; message: string } | { type: 'export'; data: unknown };
export interface DeviceContext { now(): number; self(): number; broadcast(text: string): void }
export interface DevicePacket { source: number; rssi: number; text: string }
export interface DeviceDefinition<State = any> {
  initialState(): State;
  onInput?(context: DeviceContext, state: State, text: string): State | void;
  onPacket?(context: DeviceContext, state: State, packet: DevicePacket): State | void;
}
export type DeviceDefinitions = Record<string, DeviceDefinition>;
export interface Engine {
  registerDeviceDefinition(kind: string, definition: DeviceDefinition): void;
  addDevice(kind: string, name: string, x: number, y: number): number;
  setPacketProcessing(id: number, arrivalDelay: number, serviceTime: number, capacity: number): void;
  setKeyframe(time: number, id: number, x: number, y: number): void;
  scheduleSend(time: number, id: number, text: string, hops: number): void;
  runUntil(time: number): void;
  snapshot(): string;
  readEvents(from: number): string;
  exportJson(): string;
  delete(): void;
}
export interface WasmModule { Playground: new (threshold: number, delay: number) => Engine; getExceptionMessage(error: CppError): [string, string] }
/** A thrown C++ exception: its pointer (Emscripten before 5.0.5) or a CppException object. */
export type CppError = number | { excPtr: number };
