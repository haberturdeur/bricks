export interface SimulationEvent { id: string; time: number; kind: string; [key: string]: unknown }
export interface Frame<State, Event extends SimulationEvent = SimulationEvent> {
  time: number; duration: number; state: State; events: readonly Event[];
}
/** Implement this interface around any C++/WASM game, including a worker proxy. */
export interface GameAdapter<Scenario, State, Input = never, Event extends SimulationEvent = SimulationEvent> {
  load(scenario: Scenario): Promise<Frame<State, Event>> | Frame<State, Event>;
  seek(time: number): Promise<Frame<State, Event>> | Frame<State, Event>;
  dispatch?(input: Input): Promise<Frame<State, Event>> | Frame<State, Event>;
  exportTrace(): Promise<unknown> | unknown;
  dispose(): void;
}
export interface EventContext { replay: boolean }

/** Owns one game instance. Listeners are observations; rules belong in the adapter. */
export class Simulator<Scenario, State, Input = never, Event extends SimulationEvent = SimulationEvent> {
  private frame?: Frame<State, Event>;
  private listeners = new Set<(frame: Frame<State, Event>) => void>();
  private eventListeners = new Set<{ kind: string; fn: (event: Event, context: EventContext) => void }>();
  private errors = new Set<(error: unknown) => void>();
  private seen = new Set<string>();
  private tail: Promise<unknown> = Promise.resolve();
  private disposed = false;
  private timer?: ReturnType<typeof setTimeout>;
  private playbackEpoch = 0;
  private speed = 1;
  constructor(private adapter: GameAdapter<Scenario, State, Input, Event>) {}
  get current() { return this.frame; }
  get playing() { return this.timer !== undefined; }
  onFrame(fn: (frame: Frame<State, Event>) => void) { this.listeners.add(fn); if (this.frame) this.notify(() => fn(this.frame!)); return () => { this.listeners.delete(fn); }; }
  on(kind: string, fn: (event: Event, context: EventContext) => void) { const entry = { kind, fn }; this.eventListeners.add(entry); return () => { this.eventListeners.delete(entry); }; }
  onError(fn: (error: unknown) => void) { this.errors.add(fn); return () => { this.errors.delete(fn); }; }
  private notify(fn: () => void) { try { fn(); } catch (error) { for (const listener of this.errors) { try { listener(error); } catch { /* Error handlers must not corrupt simulation. */ } } } }
  private enqueue<T>(fn: () => T | Promise<T>): Promise<T> {
    if (this.disposed) return Promise.reject(new Error('Simulator is disposed'));
    const next = this.tail.then(() => { if (this.disposed) throw new Error('Simulator is disposed'); return fn(); });
    this.tail = next.catch(() => {});
    return next;
  }
  private publish(frame: Frame<State, Event>, replay: boolean, reset: boolean) {
    if (this.disposed) return frame;
    if (reset) this.seen.clear();
    this.frame = frame;
    for (const listener of [...this.listeners]) this.notify(() => listener(frame));
    for (const event of [...frame.events].sort((a, b) => a.time - b.time)) {
      if (event.time > frame.time || this.seen.has(event.id)) continue;
      this.seen.add(event.id);
      for (const entry of [...this.eventListeners]) if (entry.kind === '*' || entry.kind === event.kind) this.notify(() => entry.fn(event, { replay }));
    }
    return frame;
  }
  load(scenario: Scenario) { this.pause(); return this.enqueue(async () => this.publish(await this.adapter.load(scenario), true, true)); }
  seek(time: number) {
    this.pause();
    return this.enqueue(async () => {
      if (!this.frame) throw new Error('Load a scenario first');
      if (!Number.isFinite(time) || time < 0 || time > this.frame.duration) throw new Error('Time outside scenario duration');
      const rewind = time < this.frame.time;
      return this.publish(await this.adapter.seek(time), true, rewind);
    });
  }
  dispatch(input: Input) { return this.enqueue(async () => { if (!this.frame) throw new Error('Load a scenario first'); if (!this.adapter.dispatch) throw new Error('This game does not accept inputs'); return this.publish(await this.adapter.dispatch(input), false, false); }); }
  exportTrace() { return this.enqueue(() => this.adapter.exportTrace()); }
  play(speed = this.speed) {
    if (this.disposed || !this.frame) throw new Error('Load a scenario first');
    if (!Number.isFinite(speed) || speed <= 0 || speed > 16) throw new Error('Speed must be greater than zero and at most 16');
    this.pause(); this.speed = speed;
    if (this.frame.time >= this.frame.duration) return;
    const epoch = this.playbackEpoch, wall = performance.now(), start = this.frame.time;
    const tick = async () => {
      try {
        await this.enqueue(async () => {
          if (epoch !== this.playbackEpoch || !this.frame) return;
          const target = Math.min(this.frame.duration, start + (performance.now() - wall) * speed);
          this.publish(await this.adapter.seek(target), false, false);
        });
      } catch (error) { this.notify(() => { throw error; }); this.pause(); return; }
      if (epoch === this.playbackEpoch && this.frame && this.frame.time < this.frame.duration) this.timer = setTimeout(tick, 16);
      else if (epoch === this.playbackEpoch) this.timer = undefined;
    };
    this.timer = setTimeout(tick, 0);
  }
  pause() { ++this.playbackEpoch; if (this.timer !== undefined) clearTimeout(this.timer); this.timer = undefined; }
  dispose() { if (this.disposed) return; this.pause(); this.disposed = true; void this.tail.finally(() => this.adapter.dispose()); this.listeners.clear(); this.eventListeners.clear(); this.errors.clear(); }
}
