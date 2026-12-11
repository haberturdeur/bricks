# Disnet browser client

Dependency-free ES modules for Web Serial, WebUSB and Web Bluetooth, targeting
desktop browsers and Chrome on Android. See the [feature contract](../docs/browser-android.md)
for platform constraints, station identity, bounded queues and unfinished firmware work.
No install or bundler is required. Serve this directory over HTTPS (or localhost).

```js
import {
  MeshClient, loadStationId, requestSerial, requestUsb, requestBluetooth,
  bindPageLifecycle, Scope, Role,
} from './src/index.js';

// A production deployment provisions a unique ID per station. This helper is for
// a single active tab; storage is shared by tabs on the same origin.
const mesh = new MeshClient({ self: loadStationId(), domain: 7 });
bindPageLifecycle(mesh);
mesh.addEventListener('state', ({ detail }) => console.log(detail));
mesh.addEventListener('message', ({ detail }) => console.log('data', detail));
mesh.addEventListener('neighborhood', ({ detail }) => console.log('nearby', detail.origin));
mesh.addEventListener('error', ({ detail }) => console.error(detail));
const framedLogs = new TextDecoder(), rawLogs = new TextDecoder();
mesh.addEventListener('log', ({ detail }) => {
  const decoder = detail.framed ? framedLogs : rawLogs;
  console.log(decoder.decode(detail.bytes, { stream: true }));
});
mesh.addEventListener('state', ({ detail }) => {
  if (detail.state === 'disconnected') { framedLogs.decode(); rawLogs.decode(); }
});

// Choose ONE path, from its own button click. Feature-detect the corresponding API.
serialButton.onclick = async () => {
  try { mesh.connect(await requestSerial()); } catch (error) { console.error(error); }
};
usbButton.onclick = async () => {
  try { mesh.connect(await requestUsb()); } catch (error) { console.error(error); }
};
bluetoothButton.onclick = async () => {
  try { mesh.connect(await requestBluetooth({ role: Role.BluetoothPeer })); }
  catch (error) { console.error(error); }
};

// Enable send only after state === 'ready'; Queued means local admission, not delivery.
sendButton.onclick = () => console.log(mesh.send(new TextEncoder().encode('hello'), {
  scope: Scope.LocalExchange,
}));
disconnectButton.onclick = () => mesh.disconnect();
```

Disable connect buttons while connecting/connected and await `disconnect()` before
opening the next transport. A connected device must run the matching binary mesh
session, not the existing text console. Android USB requires an accessible CDC-ACM
pair or explicit bulk interface configuration; CP210x/CH340 control protocols are
not implemented. BLE requires the Disnet GATT service described in the feature doc.

Run the tests from the repository root:

```sh
npm --prefix disnet/web test
```

Tests require Node 22+ and a C++20 compiler (`CXX`, default `c++`) on a POSIX host.
They use API doubles and a real C++ peer over pipes, without accessing hardware.

Optional [console sharing](../docs/console-sharing.md) exposes boot/panic bytes and
framed diagnostics through `log` events. ESP firmware writer/input integration is
still required before sharing the existing console safely.
