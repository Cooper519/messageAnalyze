import { defineConfig } from "vite"
import { viteSingleFile } from "vite-plugin-singlefile"

// 工作台和离线报告共用此入口，资源均内嵌，不依赖外部服务。
export default defineConfig({
  plugins: [viteSingleFile()],
  build: { modulePreload: false },
})
