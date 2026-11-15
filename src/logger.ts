import { appendFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";

type LogFields = Record<string, unknown>;

const logPath = join(process.cwd(), "data", "bearly-secure.log");

export function logEvent(eventName: string, fields: LogFields = {}): void {
  mkdirSync(dirname(logPath), { recursive: true });

  appendFileSync(
    logPath,
    `${JSON.stringify({
      timestamp: new Date().toISOString(),
      event: eventName,
      ...redact(fields),
    })}\n`,
  );
}

function redact(fields: LogFields = {}): LogFields {
  const keys = [
    "sessionId",
    "resetToken",
    "resetLink",
    "secret",
    "adminNotes",
    "storagePath",
    "email",
    "shippingName",
    "shippingAddress",
    "shippingCity",
    "shippingRegion",
    "shippingPostalCode",
    "originalName"
  ];

  for (const key of keys) {
    if (key in fields) {
      fields[key] = "[REDACTED]";
    }
  }

  return fields;
}
