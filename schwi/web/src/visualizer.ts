import type { Simulator, SimulationEvent, Frame } from './core.js';
export interface VisualDevice { id: string | number; x: number; y: number; name?: string; kind?: string; state?: unknown }
export interface Scene { devices: readonly VisualDevice[]; range?: number }
export interface VisualizerOptions<State> {
  project(state: State): Scene;
  onSelect?(device: VisualDevice): void;
  onMove?(device: VisualDevice, position: { x: number; y: number }, time: number): void | Promise<void>;
  height?: string;
}
/** An isolated optional view. Does not own/dispose the simulator passed to it. */
export function mountVisualizer<Scenario, State, Input, Event extends SimulationEvent>(container: HTMLElement, simulator: Simulator<Scenario, State, Input, Event>, options: VisualizerOptions<State>) {
  const document = container.ownerDocument;
  const wrapper = document.createElement('div');
  const root = wrapper.attachShadow({ mode: 'open' });
  root.innerHTML = `<style>
    :host{display:block;font:14px system-ui;color:#dce4f3;color-scheme:dark}*{box-sizing:border-box}
    .widget{background:#101a29;border:1px solid #30445e;border-radius:10px;overflow:hidden;display:flex;flex-direction:column;height:var(--schwi-height,540px);min-height:340px}
    header,.controls{display:flex;align-items:center;gap:8px;padding:10px 12px;border-bottom:1px solid #30445e;flex-wrap:wrap}
    header strong{margin-right:auto}button,select{font:inherit;color:inherit;background:#1b2d43;border:1px solid #42556f;border-radius:5px;padding:5px 9px;cursor:pointer}button:disabled{opacity:.4;cursor:default}[aria-pressed=true]{background:#19534f;color:#91f2e8}button:focus-visible,input:focus-visible{outline:2px solid #64d8d0}
    svg{background:radial-gradient(ellipse,#1d3149,#0e1623);display:block;flex:1;width:100%;min-height:180px;touch-action:none}.node{cursor:pointer}text{font:3px system-ui;fill:#dce4f3;text-anchor:middle;paint-order:stroke;stroke:#101a29;stroke-width:.6}
    input[type=range]{flex:1;min-width:80px;accent-color:#64d8d0}.details{font:12px/1.6 ui-monospace,monospace;padding:8px 12px;max-height:110px;overflow:auto;white-space:pre-wrap;border-top:1px solid #30445e}.events{white-space:pre-wrap;height:90px;overflow:auto;padding:8px 12px;font:12px/1.7 ui-monospace,monospace}.error{color:#ffb2a8;padding:0 12px}output{font-variant-numeric:tabular-nums;min-width:65px}.mode{margin-left:auto}[hidden]{display:none!important}
  </style><section class="widget"><header><strong>Game simulation</strong><button data-action="fit">Fit view</button><button data-action="mode" aria-pressed="false" ${options.onMove ? '' : 'hidden'}>Edit positions</button></header><svg viewBox="-60 -40 120 80" aria-label="Game device positions"><g class="links"></g><g class="nodes"></g></svg><div class="controls"><button data-action="reset">Reset</button><button data-action="play">Play</button><button data-action="step">+100 ms</button><select aria-label="Playback speed"><option value="0.5">0.5×</option><option value="1" selected>1×</option><option value="2">2×</option><option value="4">4×</option></select><output>0.000 s</output><input aria-label="Simulation time" type="range" min="0" max="10000" value="0" step="1" /></div><div class="details">Select a device to inspect its game state.</div><div class="events" aria-label="Simulation events"></div><p class="error" role="alert"></p></section>`;
  if (options.height) wrapper.style.setProperty('--schwi-height', options.height);
  container.append(wrapper);
  const svg = root.querySelector('svg')!;
  const slider = root.querySelector('input')!;
  const play = root.querySelector<HTMLButtonElement>('[data-action=play]')!;
  const error = root.querySelector<HTMLElement>('.error')!;
  const esc = (value: unknown) => String(value).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);
  let scene: Scene = { devices: [] }, selected: string | undefined, fitted = false, editing = false;
  let pending = false, queuedSeek: number | undefined;
  let drag: { device: VisualDevice; x: number; y: number; startX: number; startY: number } | undefined;
  let alive = true;
  const handlers = new AbortController();
  const events: string[] = [];
  const showError = (e: unknown) => { if (alive) error.textContent = e instanceof Error ? e.message : String(e); };
  const fit = () => {
    if (!scene.devices.length) return;
    const xs = scene.devices.map(d => d.x), ys = scene.devices.map(d => d.y);
    const x = Math.min(...xs) - 20, y = Math.min(...ys) - 20;
    svg.setAttribute('viewBox', `${x} ${y} ${Math.max(...xs) - x + 20} ${Math.max(...ys) - y + 20}`);
    fitted = true;
  };
  const draw = () => {
    root.querySelector('.nodes')!.innerHTML = scene.devices.map(d => `<g class="node" data-id="${esc(d.id)}" transform="translate(${d.x} ${d.y})" role="button" tabindex="0" aria-label="${esc(d.name ?? d.id)}"><circle r="6" fill="transparent" pointer-events="all"/><circle r="${String(d.id) === selected ? 4.8 : 3.5}" fill="#132639" stroke="#64d8d0" stroke-width=".6"/><circle r="1" fill="#64d8d0"/><text y="9">${esc(d.name ?? d.id)}</text></g>`).join('');
    const links: string[] = [];
    if (scene.range !== undefined) for (let i = 0; i < scene.devices.length; ++i) for (let j = i + 1; j < scene.devices.length; ++j) {
      const a = scene.devices[i], b = scene.devices[j];
      if (Math.hypot(a.x - b.x, a.y - b.y) <= scene.range) links.push(`<line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke="#4a6585" stroke-width=".3" stroke-dasharray="1 1"/>`);
    }
    root.querySelector('.links')!.innerHTML = links.join('');
    const device = scene.devices.find(d => String(d.id) === selected);
    if (device) root.querySelector('.details')!.textContent = `${device.name ?? device.id} · (${device.x.toFixed(1)}, ${device.y.toFixed(1)})\n${JSON.stringify(device.state ?? device, null, 2)}`;
  };
  const unsubscribe = simulator.onFrame((frame: Frame<State, Event>) => {
    scene = options.project(frame.state);
    if (scene.devices.some(d => !Number.isFinite(d.x) || !Number.isFinite(d.y))) { showError('Device positions must be finite'); return; }
    slider.max = String(frame.duration); slider.value = String(frame.time);
    root.querySelector('output')!.textContent = `${(frame.time / 1000).toFixed(3)} s`;
    play.textContent = simulator.playing && frame.time < frame.duration ? 'Pause' : 'Play';
    if (!fitted) fit(); draw();
  });
  const offEvents = simulator.on('*', (event, context) => {
    if (context.replay && event.time === 0) events.length = 0;
    events.push(`${(event.time / 1000).toFixed(3)} s · ${event.kind}`);
    if (events.length > 80) events.shift();
    root.querySelector('.events')!.textContent = events.slice(-12).join('\n');
  });
  const offError = simulator.onError(showError);
  async function seek(time: number) {
    queuedSeek = time;
    if (pending) return;
    pending = true;
    try { while (queuedSeek !== undefined && alive) { const next = queuedSeek; queuedSeek = undefined; await simulator.seek(next); } }
    catch (e) { showError(e); }
    finally { pending = false; }
  }
  root.addEventListener('click', async event => {
    const element = event.target as Element, action = element.closest<HTMLElement>('[data-action]')?.dataset.action;
    try {
      if (action === 'fit') fit();
      if (action === 'play') {
        if (simulator.playing) simulator.pause();
        else { if (simulator.current?.time === simulator.current?.duration) await simulator.seek(0); simulator.play(Number(root.querySelector('select')!.value)); }
        play.textContent = simulator.playing ? 'Pause' : 'Play';
      }
      if (action === 'step') await seek(Math.min(simulator.current!.duration, simulator.current!.time + 100));
      if (action === 'reset') { events.length = 0; await seek(0); }
      if (action === 'mode') { simulator.pause(); editing = !editing; element.setAttribute('aria-pressed', String(editing)); play.textContent = 'Play'; }
    } catch (e) { showError(e); }
  }, { signal: handlers.signal });
  slider.addEventListener('input', () => { void seek(Number(slider.value)); }, { signal: handlers.signal });
  root.querySelector('select')!.addEventListener('change', () => { if (simulator.playing) simulator.play(Number(root.querySelector('select')!.value)); }, { signal: handlers.signal });
  function point(event: PointerEvent) { const p = svg.createSVGPoint(); p.x = event.clientX; p.y = event.clientY; return p.matrixTransform(svg.getScreenCTM()!.inverse()); }
  svg.addEventListener('keydown', event => {
    if (event.key !== 'Enter' && event.key !== ' ') return;
    const node = (event.target as Element).closest<SVGElement>('[data-id]');
    const device = scene.devices.find(d => String(d.id) === node?.dataset.id);
    if (device) { event.preventDefault(); selected = String(device.id); try { options.onSelect?.(device); } catch (e) { showError(e); } draw(); }
  }, { signal: handlers.signal });
  svg.addEventListener('pointerdown', event => {
    const node = (event.target as Element).closest<SVGElement>('[data-id]');
    const device = scene.devices.find(d => String(d.id) === node?.dataset.id);
    if (!device) return;
    selected = String(device.id); options.onSelect?.(device); draw();
    if (editing && options.onMove) { simulator.pause(); const p = point(event); drag = { device, x: p.x, y: p.y, startX: device.x, startY: device.y }; svg.setPointerCapture(event.pointerId); }
  }, { signal: handlers.signal });
  svg.addEventListener('pointermove', event => { if (!drag) return; const p = point(event); drag.device.x = drag.startX + p.x - drag.x; drag.device.y = drag.startY + p.y - drag.y; draw(); }, { signal: handlers.signal });
  svg.addEventListener('pointerup', event => { if (!drag) return; const d = drag; drag = undefined; if (svg.hasPointerCapture(event.pointerId)) svg.releasePointerCapture(event.pointerId); Promise.resolve(options.onMove?.(d.device, { x: d.device.x, y: d.device.y }, simulator.current!.time)).catch(showError); }, { signal: handlers.signal });
  svg.addEventListener('pointercancel', () => { if (drag) { drag.device.x = drag.startX; drag.device.y = drag.startY; drag = undefined; draw(); } }, { signal: handlers.signal });
  return { element: wrapper, fit, destroy() { if (!alive) return; alive = false; handlers.abort(); unsubscribe(); offEvents(); offError(); wrapper.remove(); } };
}
