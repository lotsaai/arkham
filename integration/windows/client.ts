import { readFile } from "node:fs/promises";

const [protocol, parameters] = process.argv.slice(2);
const protocols = ["http", "postgres", "ssh", "redis", "smtp", "ldap", "nats", "amqp"];
if (process.platform !== "win32" || !protocols.includes(protocol) || !parameters) {
  throw new Error("expected a Windows protocol and its fixture manifest");
}
const { environment, required } = JSON.parse(await readFile(parameters, "utf8")) as {
  environment: Record<string, string>;
  required: string[];
};
for (const key of ["SSL_CERT_FILE", ...required]) {
  if (!process.env[key]) throw new Error(`arkham agent did not inject ${key}`);
}
Object.assign(process.env, environment, { PROTOCOL_CLIENT_CA: process.env.SSL_CERT_FILE });
// The selected scenario reads process.env at import time.
await import(`./${protocol}.ts`);
