import { Component, useEffect, useRef, useState, type ReactNode } from "react"
import { createRoot } from "react-dom/client"
import { Activity, ChevronDown, Plus, Power, Server } from "lucide-react"
import { Home } from "./Home"
import { Dashboard } from "./Dashboard"
import { fmt, problem, readReport, request, taskPath, type Result, type Status } from "./model"
import { Notice } from "./shared"
import "../font.css"
import "./style.css"

const embedded = document.querySelector("#report")

function Service({status,refresh,fail,stop,busy}: {
  status:Status; refresh:()=>void; fail:(e:string)=>void; stop:()=>void; busy:boolean
}) {
  const [saving,setSaving] = useState(false)
  async function update(action:string,body:object) {
    setSaving(true)
    try {
      await request(action,body)
      if (action==="quit") stop()
      else await refresh()
    } catch (e) {fail(problem(e))}
    finally {setSaving(false)}
  }
  return <details className="service" onToggle={e=>{if(e.currentTarget.open) refresh()}}
    onBlur={e=>{if(!e.currentTarget.contains(e.relatedTarget)) e.currentTarget.open=false}}
    onKeyDown={e=>{if(e.key==="Escape") e.currentTarget.open=false}}>
    <summary aria-label="本地服务"><Server/><span>{status.running||busy?"任务进行中":"本地服务"}</span><ChevronDown/></summary>
    <div className="popover">
      <strong>{status.engine || "未检测到 tshark"}</strong>
      <p>Go 堆内存 {fmt(status.memory_mb,1)} MiB</p>
      <label className="inline">
        <input type="checkbox" checked={status.keep_alive} disabled={saving||status.keep_locked}
          onChange={e=>update("keep",{keep_alive:e.target.checked})}/>保持后台运行
      </label>
      <small>{status.keep_locked?"由启动参数指定":status.keep_alive?"关闭页面后继续运行":"关闭所有页面后，空闲服务将自动退出"}</small>
      <button className="exit" disabled={busy||status.running||saving} onClick={()=>{
        if(window.confirm("退出服务？其他已打开的工作台也会断开连接。")) update("quit",{})
      }}><Power/>退出服务</button>
    </div>
  </details>
}

// 本机打开的 JSON 与内嵌 HTML 都只用报告快照，不能将其视为服务端任务。
function App() {
  const [status,setStatus] = useState<Status>()
  const [result,setResult] = useState<Result|undefined>(()=>embedded ? JSON.parse(embedded.textContent!) : undefined)
  const [online,setOnline] = useState(false)
  const [busy,setBusy] = useState(false)
  const [stopped,setStopped] = useState(false)
  const [error,setError] = useState("")
  const select = useRef<HTMLInputElement>(null)
  async function refresh() {
    try {setStatus(await request<Status>("status"))}
    catch {setError("无法连接本地服务。请重新启动 PacketLab，或打开已有的 report.json。")}
  }
  useEffect(()=>{
    if (embedded || stopped) return
    refresh()
    const heartbeat = ()=>{
      request("heartbeat",{}).catch(()=>setError("本地服务已断开，请检查服务后刷新页面。"))
    }
    // 后台定时器可能被浏览器节流，标签页恢复可见时立即续期。
    const resume = ()=>{ if (document.visibilityState==="visible") heartbeat() }
    const timer = window.setInterval(heartbeat,15000)
    document.addEventListener("visibilitychange",resume)
    return ()=>{
      window.clearInterval(timer)
      document.removeEventListener("visibilitychange",resume)
    }
  },[stopped])
  useEffect(()=>{
    document.documentElement.lang = result?.report.lang==="en"?"en":"zh-CN"
    document.title = "PacketLab · " + (result?.report.sources?.[0]?.name || "报文分析")
  },[result])

  function done(r:Result,fromServer=true) {
    setError(""); setResult(r); setOnline(fromServer)
    if (fromServer) refresh()
  }
  async function load(id:string) {
    if (busy) return
    setBusy(true)
    try { done(await request<Result>(taskPath(id))) }
    catch(e) {setError(problem(e))}
    finally {setBusy(false)}
  }
  const home = ()=>{ setResult(undefined); setError(""); refresh() }
  if (stopped) return <main className="home"><h1>本地服务已退出</h1><p>可以关闭此页面。</p></main>

  return <>
    <header>
      <div className="top row">
        <div className="brand"><Activity size={26} strokeWidth={2.5}/>PacketLab</div>
        {embedded?<span>{result?.report.lang==="en"?"Offline report":"离线报告"}</span>:
          <div className="row">
            {result && <button onClick={home}><Plus/>新分析</button>}
            {status && <Service status={status} refresh={refresh} fail={setError} stop={()=>setStopped(true)} busy={busy}/>}
          </div>}
      </div>
    </header>
    {!embedded && <input type="file" hidden accept=".json" ref={select} onChange={async e=>{
      const file = e.target.files?.[0]
      e.target.value=""
      if(!file) return
      setBusy(true)
      try {done({report:await readReport(file)},false)}
      catch(err) {setError(problem(err))}
      finally {setBusy(false)}
    }}/>}
    {error && <div className="alert"><Notice dismiss={()=>setError("")}>{error}</Notice></div>}
    {result ? <Dashboard result={result} online={online} ai={Boolean(status?.ai)}/> :
      <Home status={status} open={()=>select.current?.click()} load={load} done={done} busy={busy} running={setBusy}/>}
  </>
}

class Boundary extends Component<{children:ReactNode}> {
  state = {failed:false}
  static getDerivedStateFromError() { return {failed:true} }
  render() {
    return this.state.failed ? <main role="alert">无法显示报告。请检查文件是否完整，或使用相同版本重新生成。
      {!embedded && <button onClick={()=>location.reload()}>重新打开工作台</button>}</main> : this.props.children
  }
}

createRoot(document.getElementById("root")!).render(<Boundary><App/></Boundary>)
