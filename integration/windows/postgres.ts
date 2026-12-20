// Exercise PostgreSQL through Windows capture using Bun's native driver.
import { SQL } from "bun";
import { ATTEMPT_TIMEOUT_MS, ca, errorText, finish, race, retry, stage } from "./lib.ts";

const pgUrl = process.env.DATABASE_URL;
if (!pgUrl) throw new Error("PostgreSQL fixture requires DATABASE_URL");

const url = new URL(pgUrl);
const realPassword = "arkham_real_password_01";
// The injected URL uses sslmode=require. Require both CA and hostname validation.
url.searchParams.set("sslmode", "verify-full");

function openPg(url: URL): SQL {
  return new SQL(url.toString(), {
    tls: { ca, rejectUnauthorized: true },
    connectionTimeout: ATTEMPT_TIMEOUT_MS / 1000,
    max: 1,
  });
}

await retry("", "postgres mitm swaps the password for a real server", async () => {
  const client = openPg(url);
  try {
    const rows = await race("pg query", client`SELECT 'ok' AS ok`);
    return rows[0]?.ok === "ok";
  } catch (err) {
    throw new Error(safeErrorText(err));
  } finally {
    await client.close({ timeout: 0 });
  }
});

function safeErrorText(err: unknown): string {
  const text = errorText(err);
  if (text.includes(realPassword) || Bun.inspect(err).includes(realPassword)) {
    console.error("FAIL pg error disclosed the real password");
    process.exit(1);
  }
  return text;
}

const wrongUrl = new URL(url);
wrongUrl.password = "not-the-pg-decoy";
await retry("postgres", "postgres non-decoy password is not swapped", async () => {
  const client = openPg(wrongUrl);
  try {
    await race("pg connect with wrong password", client.connect());
    return false;
  } catch (err) {
    const text = safeErrorText(err);
    const errno = err instanceof Error && "errno" in err ? err.errno : undefined;
    stage(`pg unswapped error: ${typeof errno === "string" ? `${errno} ` : ""}${text}`);
    return errno === "28P01" || /\b28P01\b|password authentication failed/i.test(text);
  } finally {
    await client.close({ timeout: 0 });
  }
});

await finish();
