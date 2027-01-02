// http scenarios through arkham's transparent capture. The client holds only decoys.
import { connect } from "node:net";
import { FAKE, OIDC_FAKE_SECRET, race, stage, tlsTo, exchange, retry, ca, finish } from "./lib.ts";
const httpsApi = process.env.PROTOCOL_HTTPS_API ?? "https://api:8443";
const httpApi = process.env.PROTOCOL_HTTP_API ?? "http://api:8000";
const tcpApi = new URL(process.env.PROTOCOL_TCP_API ?? "tcp://api:9000");
const spliceApi = new URL(process.env.PROTOCOL_SPLICE_API ?? "tls://api:9444");
// 1. https:// grant, HTTP over MITM TLS: server must see the real bearer;
//    the redacted body comes back carrying the fake.
await retry("https", "https mitm substitutes request and redacts response", async () => {
  const resp = await race(
    "https echo",
    fetch(`${httpsApi}/echo`, {
      headers: { authorization: `Bearer ${FAKE}` },
      tls: { ca },
    }),
  );
  const body = await race("https echo body", resp.text());
  stage(`http reply: ${JSON.stringify({ status: resp.status, body })}`);
  return resp.status === 200 && body === `token:${FAKE}\n`;
});

// 2. http:// grant, cleartext HTTP through transparent capture: server must
//    see the real bearer; the redacted body comes back carrying the fake.
await retry("http", "http mitm substitutes request and redacts response", async () => {
  const resp = await race(
    "http echo",
    fetch(`${httpApi}/echo`, {
      headers: { authorization: `Bearer ${FAKE}` },
    }),
  );
  const body = await race("http echo body", resp.text());
  stage(`http reply: ${JSON.stringify({ status: resp.status, body })}`);
  return resp.status === 200 && body === `token:${FAKE}\n`;
});

// 3. tcp:// grant, cleartext raw stream: opaque substitution toward the server.
//    Scenarios 3 and 5 stay on raw sockets. They speak the demo's own AUTH <token> line protocol from integration/api/server.ts, which has no client library.
await retry("tcp", "tcp raw substitutes the request", async () => {
  stage(`tcp ${tcpApi.host} connecting`);
  const sock = connect(Number(tcpApi.port), tcpApi.hostname);
  const ready = Promise.withResolvers<void>();
  sock.once("connect", ready.resolve);
  sock.once("error", ready.reject);
  await race("tcp connect", ready.promise);
  stage(`tcp ${tcpApi.host} connected`);
  return (await exchange(sock, `AUTH ${FAKE}\n`)) === "OK\n";
});

// 5. No grant: the guest trusts Arkham's TLS leg, but the credential is
//    not substituted. The upstream rejects and echoes the unmodified decoy.
await retry("", "grantless tls keeps the credential unchanged", async () => {
  const tls = await tlsTo(spliceApi.hostname, Number(spliceApi.port), ca);
  return (await exchange(tls, `AUTH ${FAKE}\n`)) === `ERR ${FAKE}\n`;
});

// 7. OAuth2 client_credentials against a fnox lease: arkham answers the
//    token request itself with a decoy access token (never the real value),
//    obtained by fnox with the real client secret, and that decoy swaps
//    back to the real access token on the API call to the issuer host.
//    Garbage tokens stay unauthorized.
const issuer = process.env.PROTOCOL_ISSUER ?? httpsApi;
const issuerHost = process.env.PROTOCOL_ISSUER_HOST;
const issuerHeaders = issuerHost ? { host: issuerHost } : {};
await retry(new URL(issuer).protocol.slice(0, -1), "oauth2 lease answers with a decoy that substitutes", async () => {
  const basic = Buffer.from(`demo-client:${OIDC_FAKE_SECRET}`).toString("base64");
  const tokenResp = await fetch(`${issuer}/token`, {
    method: "POST",
    headers: { ...issuerHeaders, authorization: `Basic ${basic}`, "content-type": "application/x-www-form-urlencoded" },
    body: "grant_type=client_credentials",
    tls: { ca },
    protocol: "http1.1",
  });
  if (tokenResp.status !== 200) {
    stage(`token endpoint status ${tokenResp.status}`);
    return false;
  }
  const { access_token: minted, token_type: tokenType } = (await tokenResp.json()) as { access_token: string; token_type: string };
  stage(`minted token head: ${minted.slice(0, 8)}…`);
  // The minted decoy is hex at the real token's length; the real access
  // token is not hex. A shape check proves the lease answered without the
  // client ever learning the real value.
  if (!/^[0-9a-f]+$/.test(minted) || tokenType !== "Bearer" || minted === OIDC_FAKE_SECRET) {
    return false;
  }
  const apiResp = await fetch(`${issuer}/api`, {
    headers: { ...issuerHeaders, authorization: `Bearer ${minted}` },
    tls: { ca },
    protocol: "http1.1",
  });
  if (apiResp.status !== 200 || (await apiResp.text()) !== "ok\n") {
    return false;
  }
  const badResp = await fetch(`${issuer}/api`, {
    headers: { ...issuerHeaders, authorization: "Bearer not-a-token" },
    tls: { ca },
    protocol: "http1.1",
  });
  return badResp.status === 401;
});

await finish();
