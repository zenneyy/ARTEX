import { fileURLToPath } from "node:url";

// 静态导出：`NEXT_EXPORT=1 next build` 产出纯静态目录到 web/out，可直接丢进
// nginx web 根目录运行。开发(next dev)不设该变量，保留 /api 反代与热更新。
const isExport = process.env.NEXT_EXPORT === "1";
// Vercel demo：整站走 mock，无后端，无需 /api 反代。
const isMock = process.env.NEXT_PUBLIC_MOCK === "1";

const extraDevOrigins = (process.env.ARTEX_DEV_ALLOWED_ORIGINS ?? "")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);

function getModeConfig() {
  if (isExport) {
    return {
      // 纯静态导出：无 Node 运行时；图片不经优化；每个路由产出 <route>/index.html。
      output: "export",
      images: { unoptimized: true },
      trailingSlash: true,
    };
  }
  if (isMock) {
    return {
      // Vercel mock demo：无后端，不需要 /api 反代。
      images: { unoptimized: true },
    };
  }
  return {
    // 开发：把 /api/* 反代到 Go 后端（默认 :8787，可用 AUTOPENTEST_API 覆盖）。
    async rewrites() {
      const backend = process.env.AUTOPENTEST_API ?? "http://localhost:8787";
      return [{ source: "/api/:path*", destination: `${backend}/api/:path*` }];
    },
  };
}

/** @type {import('next').NextConfig} */
const nextConfig = {
  // 避免父目录的 lockfile 影响根目录推断及资源路径生成。
  turbopack: { root: fileURLToPath(new URL(".", import.meta.url)) },
  reactCompiler: true,
  // 仅允许本机及显式配置的开发来源访问 /_next/* 与 HMR，禁止通配 "*.*.*.*"。
  allowedDevOrigins: ["127.0.0.1", "localhost", ...extraDevOrigins],
  compiler: {
    removeConsole: process.env.NODE_ENV === "production",
  },
  ...getModeConfig(),
};

export default nextConfig;
