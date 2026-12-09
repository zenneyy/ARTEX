const currentYear = new Date().getFullYear();

// 文档标题与描述是公网未鉴权即可抓到的指纹面（根路径 / 404 页都会带）。
// 保持中性，产品名只出现在登录后界面（可见即已通过鉴权）。
// 服务器版本走 /api/version，前端代次走 <meta name="artex-build">。
export const APP_CONFIG = {
  name: "ARTEX",
  copyright: `© ${currentYear}, ARTEX.`,
  meta: {
    title: "Console",
    description: "Authorized operations console",
  },
};
