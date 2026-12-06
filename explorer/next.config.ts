import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  // Every page shows live chain data, so nothing is prerendered or cached.
  poweredByHeader: false,
  // A self-contained server in .next/standalone, for deployment.
  output: "standalone",
  outputFileTracingRoot: __dirname,
  turbopack: {
    rules: {
      "*.css": {
        loaders: ["@tailwindcss/turbopack"],
        as: "*.css",
      },
    },
  },
  async headers() {
    return [
      {
        source: "/:path*",
        headers: [
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "X-Frame-Options", value: "DENY" },
          { key: "Referrer-Policy", value: "no-referrer" },
        ],
      },
    ];
  },
};

export default nextConfig;
