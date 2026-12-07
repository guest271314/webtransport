// node | deno -A | bun wtclient.js
import certificates from "./cert.json" with { type: "json" };
const { certHash } = certificates;
// const { certHash } = (await import("./cert.json", {with: { type: "json" }})).default;
// const certHash = [0,1,2...];
const encoder = new TextEncoder();
const decoder = new TextDecoder();
const CERT_DIGEST = new Uint8Array(certHash);

if (!Object.hasOwn(globalThis, "WebTransport")) {
  const { WebTransport, WebTransportError } = await import("./wt-client-bundle.js");
  Object.assign(globalThis, { WebTransport, WebTransportError });
}

var wt = new WebTransport("https://127.0.0.1:4433", {
  serverCertificateHashes: [{
    algorithm: "sha-256",
    value: new Uint8Array(certHash),
  }],
});
await wt.ready.catch((e) => console.log(e));

const o = {
  incomingServerInitiatedBiDirectionalStream: "",
  incomingServerInitiatedUniDirectionalStream: "",
  clientInitiatedBiDirectionalStream: ""
};

// Handle incoming server-initiated bidirectional streams
(async () => {
  const reader = wt.incomingBidirectionalStreams.getReader();
  while (true) {
    const { value: stream, done } = await reader.read();
    if (done) break;

    // stream has WHATWG { readable, writable }
    const textReader = stream.readable.pipeThrough(new TextDecoderStream())
      .getReader();
    const { value } = await textReader.read();
    //console.log("Received:", value);
    o.incomingServerInitiatedBiDirectionalStream = "Received " + value;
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
      o.incomingServerInitiatedUniDirectionalStream = "Push Chunk " + decoder.decode(chunk);
    }
  }
})();
var data = new Uint8Array(1024**2*20);
var dataLength = data.length;
var len = 0;
wt.closed.then(console.log).catch(console.error);
var wt_stream = await wt.createBidirectionalStream().catch(console.log);
var wt_writer = wt_stream.writable.getWriter();
await wt_writer.ready;

wt_stream.readable.pipeTo(
  new WritableStream({
    async write(value) {
      // console.clear();
      len += value.length;
      o.clientInitiatedBiDirectionalStream = "Recevied " + len + " of " + dataLength + " bytes";
      console.log(JSON.stringify(o, null, 2));
      if (len === dataLength) {
        console.log("Echo roundtrip complete");
        len = 0;
        await wt_writer.close();
        wt.close({ closeCode: 4999, reason: "Done streaming." });
        await new Promise((r) => setTimeout(r, 1000));
        process.exit(0);
      }
    },
    close() {
      console.log("readable close");
    },
    abort(reason) {
      console.log(reason);
    },
  }),
).catch(console.log);
await wt_writer.write(data);

