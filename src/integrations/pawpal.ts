import { createHmac, timingSafeEqual } from "node:crypto";

export function createPawPalReference(
  orderId: number,
  totalCents: number,
  pawPalApiKey: string
): string {
  const payload = `${orderId}:${totalCents}`;
  const signature = createHmac("sha256", pawPalApiKey)
    .update(payload)
    .digest("hex")
    .slice(0, 16);
  return `pawpal_${orderId}_${signature}`;
}

export function createPawPalCheckoutUrl(orderId: number): string {
  const checkoutUrl = new URL("https://pawpal.example/checkout");
  checkoutUrl.searchParams.set("orderId", String(orderId));
  return checkoutUrl.toString();
}

export type PawPalWebhookVerification =
  | { outcome: "unauthorized" }
  | { outcome: "malformed" }
  | { outcome: "approved"; orderId: number };

export function verifyPawPalWebhook(
  providedKey: string | undefined,
  expectedKey: string,
  payload: unknown,
): PawPalWebhookVerification {
  if (!providedKey || !expectedKey) {
    return { outcome: "unauthorized" };
  }

  const providedBuffer = Buffer.from(providedKey, "utf8");
  const expectedBuffer = Buffer.from(expectedKey, "utf8");
  if (
    providedBuffer.length !== expectedBuffer.length ||
    !timingSafeEqual(providedBuffer, expectedBuffer)
  ) {
    return { outcome: "unauthorized" };
  }

  if (typeof payload !== "object" || payload === null || Array.isArray(payload)) {
    return { outcome: "malformed" };
  }

  const payloadRecord = payload as Record<string, unknown>;
  const orderId = payloadRecord.orderId;
  if (
    typeof orderId !== "number" ||
    !Number.isSafeInteger(orderId) ||
    orderId <= 0 ||
    payloadRecord.status !== "approved"
  ) {
    return { outcome: "malformed" };
  }

  return { outcome: "approved", orderId };
}
