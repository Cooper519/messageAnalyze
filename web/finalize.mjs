import { readFileSync, readdirSync, writeFileSync } from "node:fs"
import assert from "node:assert/strict"

// 在 Go 打包之前检查单文件契约。HTML 还必须预留服务端注入报告的位置。
const notices = ["OFL.txt", ...["react","react-dom","scheduler","lucide-react"].map(name=>"node_modules/"+name+"/LICENSE")]
  .map(file=>readFileSync(file,"utf8")).join("\n\n")
const html = readFileSync("dist/index.html", "utf8")
  .replace("</body>", () => "<!--\n"+notices+"\n--></body>")
assert.deepEqual(readdirSync("dist"), ["index.html"])
assert.equal(html.split("</head>").length, 2)
assert.doesNotMatch(html, /<(?:script|img|link)\b[^>]*\b(?:src|href)\s*=\s*["'](?!data:)/i)
assert.doesNotMatch(html, /@import\s+["']|url\(\s*["']?(?:https?:|\/\/)/i)
assert.ok(html.includes("SIL OPEN FONT LICENSE"))
writeFileSync("dist/index.html",html)
console.log(new Date().toISOString(), "已验证单文件资源与报告注入点")
