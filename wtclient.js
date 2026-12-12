// WebTransport client runtime agnostic
// https://github.com/colocohen/quico
// <node | deno -A | bun | tjs run> wtclient.js
// guest271314 12-7-2026
const { certHash } =
  (await import("./cert.json", { with: { type: "json" } })).default;
const CERT_DIGEST = new Uint8Array(certHash);

if (!Object.hasOwn(globalThis, "WebTransport")) {
  if (navigator.userAgent.startsWith("txiki.js")) {
    await import("./tjs-shims.js");
  }
  const { WebTransport, WebTransportError } = await import(
    navigator.userAgent.startsWith("txiki.js")
      ? "./wt-client-bundle-tjs.js"
      : "./wt-client-bundle.js"
  );
  Object.assign(globalThis, { WebTransport, WebTransportError });
}

globalThis.WT_CLIENT = "WEBTRANSPORT_CLIENT: ";
var wt = new WebTransport("https://127.0.0.1:4433", {
  serverCertificateHashes: [{
    algorithm: "sha-256",
    value: CERT_DIGEST,
  }],
});
await wt.ready.catch((e) => console.log(e));
wt.closed.then(({closeCode, reason}) => console.log(`${WT_CLIENT}{closeCode:${closeCode}, reason:'${reason}'}`)).catch((e) => console.error(`${WT_CLIENT}${e.message}`))
var ua = navigator.userAgent;
var encoder = new TextEncoder();
var decoder = new TextDecoder();
var o = {
  incomingServerInitiatedBiDirectionalStream: "",
  incomingServerInitiatedUniDirectionalStream: "",
  clientInitiatedBiDirectionalStream: "",
};

async function writeToStdout(msg) {
  const encoded = encoder.encode(`${msg}\r`);
  if (ua.startsWith("txiki.js")) {
    return await new Blob([encoded]).stream().pipeTo(tjs.stdout, {
      preventClose: true,
    });
  }
  if (globalThis?.process?.stdout?.write?.(encoded)) return;
  console.log(msg);
}

// Handle incoming server-initiated bidirectional streams
(async () => {
  const reader = wt.incomingBidirectionalStreams.getReader();
  while (true) {
    const { value: stream, done } = await reader.read();
    if (done) break;
    const textDecoderStream = stream.readable.pipeThrough(
      new TextDecoderStream(),
    )
      .getReader();
    const { value } = await textDecoderStream.read();
    o.incomingServerInitiatedBiDirectionalStream = "Received " + value;
    console.log(`${WT_CLIENT}${o.incomingServerInitiatedBiDirectionalStream}`);    
    const writer = stream.writable.getWriter();
    await writer.write(encoder.encode("ack from client"));
    await writer.close();
  }
})();

// Handle incoming server-initiated unidirectional streams
(async () => {
  const reader = wt.incomingUnidirectionalStreams.getReader();
  while (true) {
    const { value: readable, done } = await reader.read();
    if (done) break;
    for await (const chunk of readable) {
      o.incomingServerInitiatedUniDirectionalStream = "Push Chunk " +
        decoder.decode(chunk);
      console.log(`${WT_CLIENT}${o.incomingServerInitiatedUniDirectionalStream}`);
    }
  }
})();

var data = new Uint8Array(1024 ** 2 * 20);
var dataLength = data.length;
var len = 0;
var wt_stream = await wt.createBidirectionalStream().catch(console.log);
var wt_writer = wt_stream.writable.getWriter();
await wt_writer.ready;

if (/chrome|firefox/i.test(navigator.userAgent)) {
  console?.groupCollapsed?.("wt");
}

wt_stream.readable.pipeTo(
  new WritableStream({
    async write(value) {
      len += value.length;
      o.clientInitiatedBiDirectionalStream = "Recevied " + len + " of " +
        dataLength + " bytes";
      await writeToStdout(`${WT_CLIENT}${o.clientInitiatedBiDirectionalStream}`);
      if (len === dataLength) {
        console.log(`${WT_CLIENT}Echo roundtrip complete`);
        len = 0;
        await wt_writer.close();
        wt.close({ closeCode: 4999, reason: "Done streaming." });
        console.groupEnd("wt");
        await new Promise((r) => setTimeout(r, 1000));
        try {
          globalThis?.process?.exit?.(0) || globalThis?.tjs?.exit?.(0);
        } catch (e) {
          console.warn(e);
        }
      }
    },
    close() {
      console.log(`${WT_CLIENT}readable close`);
    },
    abort(reason) {
      console.log({ reason });
    },
  }),
).catch(console.log);
await wt_writer.write(data);
