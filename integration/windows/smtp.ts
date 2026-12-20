// Runs inside the WFP-confined Bun guest; the Docker direct probe runs outside it.
import { readFile } from "node:fs/promises";
import { checkServerIdentity, TLSSocket } from "node:tls";
import SMTPConnection from "nodemailer/lib/smtp-connection";
import { ATTEMPT_TIMEOUT_MS, ca, finish, once, race, retry } from "./lib.ts";

function required(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`missing SMTP fixture parameter ${name}`);
  return value;
}

type Endpoint = {
  scheme: "smtp" | "smtps";
  host: string;
  port: number;
  user: string;
  pass: string;
};

function endpoint(scheme: Endpoint["scheme"], variable: string): Endpoint {
  const url = new URL(required(variable));
  if (url.protocol !== `${scheme}:` || !url.hostname || !url.username || !url.password) {
    throw new Error(`${variable} must name a ${scheme} endpoint with decoy credentials`);
  }
  return {
    scheme,
    host: url.hostname.replace(/^\[|\]$/g, ""),
    port: url.port ? Number(url.port) : scheme === "smtps" ? 465 : 587,
    user: decodeURIComponent(url.username),
    pass: decodeURIComponent(url.password),
  };
}

type AuthCase = {
  method?: "PLAIN" | "LOGIN";
  cleartext?: boolean;
  password?: string;
  expectedCode?: 235 | 530 | 535;
};

async function authenticate(
  target: Endpoint,
  label: string,
  { method, cleartext = false, password = target.pass, expectedCode = 235 }: AuthCase,
) {
  const { scheme, host, port, user } = target;
  const what = `${scheme} ${label}`;
  const implicit = scheme === "smtps";
  const connection = new SMTPConnection({
    host,
    port,
    secure: implicit,
    ignoreTLS: cleartext,
    requireTLS: !implicit && !cleartext,
    tls: { ca, rejectUnauthorized: true },
    connectionTimeout: ATTEMPT_TIMEOUT_MS,
    socketTimeout: ATTEMPT_TIMEOUT_MS,
  });
  const disconnected = Promise.withResolvers<never>();
  connection.on("error", disconnected.reject);
  connection.once("end", () => disconnected.reject(new Error(`${what}: SMTP connection closed`)));
  function waitFor<T>(phase: string, result: Promise<T>): Promise<T> {
    return race(`${what}: ${phase}`, Promise.race([result, disconnected.promise]));
  }

  try {
    const ready = Promise.withResolvers<void>();
    connection.connect((error) => error ? ready.reject(error) : ready.resolve());
    await waitFor("connect", ready.promise);
    if (!cleartext) {
      const socket = connection._socket;
      if (!(socket instanceof TLSSocket) || !socket.authorized) {
        throw new Error(`${what}: SMTP connection has no CA-verified TLS peer`);
      }
      // Nodemailer omits SNI for IP literals. Verify the actual peer against
      // the URL host even when Bun has no TLS servername to check.
      const mismatch = checkServerIdentity(host, socket.getPeerCertificate());
      if (mismatch) throw mismatch;
    }
    if (!method && !connection.allowsAuth) {
      throw new Error(`${what}: server did not advertise AUTH`);
    }
    const auth = Promise.withResolvers<{
      error: SMTPConnection.SMTPError | null;
      accepted: boolean | undefined;
    }>();
    connection.login({ user, pass: password, method }, (error, accepted) => auth.resolve({ error, accepted }));
    const { error, accepted } = await waitFor("AUTH", auth.promise);
    if (error) {
      if (expectedCode === 235 || error.code !== "EAUTH" || error.responseCode !== expectedCode || !error.response) {
        throw error;
      }
      console.log(`${label} ${error.response}`);
    } else {
      const reply = connection.lastServerResponse;
      if (expectedCode !== 235 || !accepted || !reply || !/^235(?:[ -]|$)/.test(reply)) {
        throw new Error(`${what}: expected SMTP AUTH reply ${expectedCode}, got ${reply || "no reply"}`);
      }
      console.log(`${label} ${reply}`);
    }
  } finally {
    connection.close();
  }
}

const submission = endpoint("smtp", "SMTP_URL");
const implicit = endpoint("smtps", "SMTPS_URL");
const wrongPassword = "not-the-password";

await once("", "SMTP Docker upstream refuses the decoy on 587 and 465", async () => {
  const evidence = await readFile(required("PROTOCOL_SMTP_DIRECT"), "utf8");
  return /^decoy refused 587 /m.test(evidence) && /^decoy refused 465 /m.test(evidence);
});

await retry("smtp", "SMTP STARTTLS AUTH PLAIN and LOGIN swap the password", async () => {
  await authenticate(submission, "before-starttls refused", { method: "PLAIN", cleartext: true, expectedCode: 530 });
  await authenticate(submission, "plain ok", { method: "PLAIN" });
  await authenticate(submission, "login ok", {});
  await authenticate(submission, "login mechanism ok", { method: "LOGIN" });
  await authenticate(submission, "wrong refused", { method: "PLAIN", password: wrongPassword, expectedCode: 535 });
  console.log("smtp ok");
  return true;
});

await retry("smtps", "SMTPS implicit TLS AUTH PLAIN swaps the password", async () => {
  await authenticate(implicit, "plain ok", { method: "PLAIN" });
  await authenticate(implicit, "wrong refused", { method: "PLAIN", password: wrongPassword, expectedCode: 535 });
  console.log("smtps ok");
  return true;
});

await finish();
