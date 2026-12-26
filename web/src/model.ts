/** 与 internal/model 对应。报告保留原始秒值，显示统一用对齐后的相对时间。 */
export type Metrics = Record<string, number>
export type Source = {
  id: number; name: string; role: string; size: number; frames: number
  start: number; end: number; offset_ms: number; confidence: string; anchors: number
  metrics: Metrics; chunks: { id: number; first: number; last: number }[]
}
export type Finding = {
  file: number; chunk: number; frame: number; time: number; aligned: number
  rule_id: string; severity: string; confidence: string; title: string; detail: string
  filter: string; protocol: string; src: string; dst: string
}
export type Counter = { name: string; packets: number; bytes: number }
export type Report = {
  id: string; schema: string; lang: string; engine: string; created: string; warnings: string[]
  start: number; end: number; metrics: Metrics; sources: Source[]; counts: Metrics
  protocols: Counter[]; conversations: Counter[]; endpoints: Counter[]; stacks: Counter[]; disabled?: string[]
  traffic: {time: number; bytes: number; packets: number}[]
  events: Finding[]; links: {a: Finding; b: Finding; kind: string; confidence: string}[]
}
export type Result = { report: Report; summary?: string }
export type Status = {
  keep_alive: boolean; keep_locked?: boolean; running: boolean; memory_mb: number
  engine: string; warnings: string[]; ai: boolean
  tasks: {id: string; name: string; created: string}[]
}
export type Delta = {
  metric: string; base: number; current: number; delta: number; regression: boolean
  missing?: "base" | "current"
}
export type Query = Partial<Record<"protocol" | "rule_id" | "severity" | "file" | "conversation", string>>
export type Scope = { from: number; to: number }

export const problem = (e: unknown) => e instanceof Error ? e.message : String(e)

// 每次请求由用户操作触发，只有服务存活心跳例外。离线模式不调用 API。
export async function request<T>(path: string, body?: object, signal?: AbortSignal): Promise<T> {
  const data = body instanceof FormData
  const res = await fetch("/api/" + path, {
    signal, method: body ? "POST" : "GET", cache: "no-store",
    headers: body ? data ? {"X-PacketLab":"1"} : {"X-PacketLab":"1","Content-Type":"application/json"} : {},
    body: data ? body : JSON.stringify(body)
  })
  const text = await res.text()
  let value
  try { value = text ? JSON.parse(text) : undefined }
  catch { throw Error("本地服务未返回 JSON (" + res.status + ")") }
  if (!res.ok) throw Error(value?.error || res.statusText)
  return value as T
}

// 抓包文件只走 multipart。这里仅打开本机 JSON，绝不根据其中的任务 ID 访问服务器。
export async function readReport(file: File) {
  if (!/\.json$/i.test(file.name)) throw Error("请选择 report.json")
  let r: Report
  try { r = JSON.parse(await file.text()) }
  catch { throw Error("无法解析 JSON") }
  if (!r?.schema || !Array.isArray(r.sources) || !r.sources.length ||
      !Number.isFinite(r.start) || !Number.isFinite(r.end) || !r.metrics ||
      ![r.protocols,r.conversations,r.endpoints,r.events,r.links,r.traffic,r.warnings,r.stacks,r.disabled]
        .every(v => !v || Array.isArray(v))) throw Error("请选择有效的 PacketLab report.json")
  return r
}

export const taskPath = (id: string) => "task/" + encodeURIComponent(id)
export const fmt = (n: number, digits=2) => Number.isFinite(n) ? n.toLocaleString("en-US", {maximumFractionDigits:digits}) : "—"
export function bytes(n: number) {
  if (!Number.isFinite(n)) return "—"
  const scale = Math.max(0,Math.min(4, Math.floor(Math.log2(n || 1)/10)))
  return fmt(n / 1024 ** scale) + " " + ["B","KiB","MiB","GiB","TiB"][scale]
}
export const second = (n: number) => fmt(n,6) + " s"
export const absolute = (t: number, utc=false) => {
  const date = new Date(t*1000)
  if (Number.isNaN(date.getTime())) return "—"
  if (!utc) date.setMinutes(date.getMinutes()-date.getTimezoneOffset())
  return date.toISOString().slice(0,-1).replace("T"," ")
}

export function label(en: boolean, key: string) {
  const names: Record<string,string[]> = {
    reference:["参考时钟","Reference"], manual:["手动","Manual"], none:["未对齐","Unaligned"],
    high:["高","High"], medium:["中","Medium"], low:["低","Low"],
    identity:["标识直连","Shared identifier"], time:["时间共现","Temporal overlap"],
    error:["错误","Error"], warn:["警告","Warning"], note:["提示","Note"],
  }
  return names[key]?.[en ? 1 : 0] ?? key
}
