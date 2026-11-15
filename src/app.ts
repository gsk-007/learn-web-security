import { randomBytes, randomUUID } from "node:crypto";
import express from "express";
import cors from "cors";
import { validateRequestOrigin } from "./csrf.ts";
import type { Dependencies } from "./dependencies.ts";
import { errorHandler, sendErrorPage } from "./errors.ts";
import { createAccountRouter } from "./routes/account.ts";
import { createAdminRouter } from "./routes/admin.ts";
import { createApiRouter } from "./routes/api.ts";
import { createArchiveRouter } from "./routes/archive.ts";
import { createAssistantRouter } from "./routes/assistant.ts";
import { createAuthRouter } from "./routes/auth.ts";
import { createPasskeyRouter } from "./routes/passkey.ts";
import { createCartRouter } from "./routes/cart.ts";
import { createCheckoutRouter } from "./routes/checkout.ts";
import { createFilesRouter } from "./routes/files.ts";
import { createImagePreviewRouter } from "./routes/imagePreview.ts";
import { createOrdersRouter } from "./routes/orders.ts";
import { createPawPalRouter } from "./routes/pawpal.ts";
import { createProductsRouter } from "./routes/products.ts";
import { createStorefrontRouter } from "./routes/storefront.ts";
import { createSupportRouter } from "./routes/support.ts";
import { migrateSensitiveDataAtRest } from "./storage/migrations.ts";
import helmet from "helmet";
import { createLoadShedder } from "./security/loadShedding.ts";
import { createRateLimiter } from "./security/rateLimit.ts";

export function createApp(deps: Dependencies): express.Express {
  migrateSensitiveDataAtRest(deps.db, deps.keyring);
  const app = express();

  const loadShedder = createLoadShedder({
    maxConcurrent: 50,
    retryAfterSeconds: 1,
  });
  const globalRateLimiter = createRateLimiter({
    windowSeconds: 60,
    max: 100,
  });
  const productApiRateLimiter = createRateLimiter({
    windowSeconds: 60,
    max: 30,
  });

  app.set("trust proxy", deps.trustedProxyHops);

  app.use((_req, res, next) => {
    const requestId = randomUUID();
    res.locals.requestId = requestId;
    res.setHeader("X-Request-ID", requestId);
    next();
  });

  app.use((_req, res, next) => {
    const cspNonce = randomBytes(16).toString("base64");
    res.locals.cspNonce = cspNonce;
    res.set("X-Content-Type-Options", "nosniff");
    // res.set("Content-Security-Policy", `default-src 'self'; script-src 'self' 'nonce-${cspNonce}'; style-src 'self'; img-src 'self' data:; frame-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'`)
    // res.set('X-Frame-Options', 'SAMEORIGIN')
    // res.set('Referrer-Policy', 'strict-origin-when-cross-origin')
    next();
  });

  app.use(
    helmet({
      contentSecurityPolicy: {
        directives: {
          // @ts-ignore
          "script-src": [
            "'self'",
            (_req, res) => `'nonce-${res.locals.cspNonce}'`,
          ],
          "style-src": ["'self'"],
          "frame-src": ["'self'"],
          upgradeInsecureRequests: null,
        },
      },
      referrerPolicy: {
        policy: "strict-origin-when-cross-origin",
      },

      xFrameOptions: {
        action: "sameorigin",
      },

      strictTransportSecurity: false,
    }),
  );

  app.use((req, res, next) => {
    if (
      req.path === "/shipping-widget.css" ||
      req.path === "/shipping-widget.js"
    ) {
      res.setHeader("Cross-Origin-Resource-Policy", "cross-origin");
    }

    next();
  });

  app.get("/health", (_req, res) => {
    res.json({ ok: true, app: "bearly-secure" });
  });
  app.get("/.well-known/security.txt", (_req, res) => {
    const expires = new Date(
      Date.now() + 180 * 24 * 60 * 60 * 1000,
    ).toISOString();
    res
      .type("text/plain")
      .send(
        [
          "Contact: mailto:security@bearlysecure.example",
          "Policy: https://bearlysecure.example/security-policy",
          `Expires: ${expires}`,
        ].join("\n"),
      );
  });
  app.use(loadShedder);
  app.use(express.static("public"));
  app.use(
    "/vendor/simplewebauthn",
    express.static("node_modules/@simplewebauthn/browser/dist/bundle"),
  );

  app.use(globalRateLimiter);

  app.use(express.urlencoded({ extended: false, limit: deps.maxRequestBodyBytes }));
  app.use(express.json({ limit: deps.maxRequestBodyBytes }));
  app.use(createPawPalRouter(deps));
  app.use(validateRequestOrigin(deps.appOrigin));
  app.use(
    "/api/products",
    productApiRateLimiter,
    cors({
      origin: "*",
      methods: ["GET"],
      allowedHeaders: [],
      credentials: false,
    }),
  );
  app.use(createApiRouter(deps));

  app.use(createArchiveRouter(deps));
  app.use(createAssistantRouter(deps));
  app.use(createImagePreviewRouter(deps));

  app.use(createAuthRouter(deps));
  app.use(createPasskeyRouter(deps));
  app.use(createAccountRouter(deps));
  app.use(createCartRouter(deps));
  app.use(createCheckoutRouter(deps));
  app.use(createFilesRouter(deps));
  app.use(createOrdersRouter(deps));
  app.use(createProductsRouter(deps));
  app.use(createSupportRouter(deps));
  app.use(createAdminRouter(deps));
  app.use(createStorefrontRouter(deps));

  app.use((_req, res) => {
    sendErrorPage(
      res,
      404,
      "Page Not Found",
      "We couldn't find the page you requested.",
    );
  });
  app.use(errorHandler);

  return app;
}
