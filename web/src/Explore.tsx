import { useState } from "react"
import { ArrowUpRight, Send } from "lucide-react"
import { FrameButton } from "./Timeline"
import { Notice, Times } from "./shared"
import {
  bytes, fmt, label, problem, readReport, request, second, taskPath,
  type Delta, type Query, type Report, type Source,
} from "./model"

export function Protocols({report:r,jump}:{report:Report; jump:(q:Query)=>void}) {
  const en=r.lang==="en"
  return <div className="tables">{([
    ["protocols",en?"Protocol layers":"协议分层"], ["stacks",en?"Stacks":"协议栈"],
    ["conversations",en?"Top conversations":"主要会话"], ["endpoints",en?"Top endpoints":"主要端点"]
  ] as const).map(([kind,title])=>{
    const clickable = kind==="protocols" || kind==="conversations"
    return <section key={kind}><h2>{title}</h2>
      {r[kind]?.length ? <table>
        <thead><tr><th>{clickable?(en?"View events":"查看事件"):(en?"Name":"名称")}</th>
          <th>{en?"Packets":"包数"}</th><th>{en?"Volume":"流量"}</th></tr></thead>
        <tbody>{r[kind].map(c=><tr key={c.name}>
          <td>{clickable?<button className="bare link" onClick={()=>jump(kind==="protocols" ?
            {protocol:c.name.toLowerCase()}:{conversation:c.name})}>{c.name}<ArrowUpRight/></button>:c.name}</td>
          <td>{fmt(c.packets)}</td><td>{bytes(c.bytes)}</td>
        </tr>)}</tbody></table>:<p>—</p>}
    </section>
  })}</div>
}

function Inspect({s,r}:{s:Source;r:Report}) {
  const [frame,setFrame]=useState("1")
  const number=Number(frame)
  const chunk=s.chunks?.find(c=>c.first<=number && c.last>=number)
  return <div className="row inspect">
    <label>{r.lang==="en"?"Frame":"原帧号"} <input type="number" min="1" max={s.frames} value={frame} onChange={e=>setFrame(e.target.value)}/></label>
    {chunk && Number.isInteger(number) ? <FrameButton report={r} file={s.id} frame={number} chunk={chunk.id}/> : "—"}
  </div>
}

export function Compare({report:r,online}:{report:Report;online:boolean}) {
  const en=r.lang==="en"
  const [term,setTerm]=useState("")
  const metrics = [...new Set([r.metrics,...r.sources.map(s=>s.metrics)].flatMap(m=>Object.keys(m||{})))].sort()
  const rows = [
    [en?"File ID":"文件编号",(s:Source)=>s.id],
    [en?"Role":"角色",(s:Source)=>s.role||"—"],
    [en?"File size":"文件大小",(s:Source)=>bytes(s.size)],
    [en?"Frames":"帧数",(s:Source)=>fmt(s.frames)],
    [en?"Duration":"时长",(s:Source)=>second(s.end-s.start)],
    [en?"Raw start":"原始起点",(s:Source)=><Times time={s.start} en={en}/>],
    [en?"Aligned start":"对齐后起点",(s:Source)=>second(s.start+s.offset_ms/1000-r.start)],
    [en?"Clock offset":"时钟偏移",(s:Source)=>fmt(s.offset_ms,6)+" ms"],
    [en?"Anchors":"锚点数",(s:Source)=>fmt(s.anchors)],
    [en?"Alignment confidence":"对齐置信度",(s:Source)=>label(en,s.confidence)],
    [en?"Chunks":"分片",(s:Source)=><details>
      <summary>{s.chunks?.length||0}</summary>{s.chunks?.map(c=><div key={c.id}>{c.id}: #{c.first}–{c.last}</div>)}
    </details>],
  ] as const
  return <div className="compare">
    <div className="scroll">
      <table><thead><tr><th>{en?"Capture":"抓包文件"}</th>{r.sources.map(s=><th key={s.id}>{s.name}</th>)}</tr></thead>
        <tbody>{rows.map(([name,get])=><tr key={name}><th>{name}</th>{r.sources.map(s=><td key={s.id}>{get(s)}</td>)}</tr>)}
        {online && <tr><th>{en?"Lookup":"原帧点查"}</th>{r.sources.map(s=><td key={s.id}><Inspect s={s} r={r}/></td>)}</tr>}
        </tbody></table>
    </div>
    <div className="row"><h2>{en?"Metrics":"指标明细"}</h2>
      <input type="search" placeholder={en?"Find a metric":"筛选指标"} value={term} onChange={e=>setTerm(e.target.value)}/>
    </div>
    <div className="scroll">
      <table><thead><tr><th>{en?"Metric":"指标"}</th><th>{en?"Report":"整体"}</th>{r.sources.map(s=><th key={s.id}>{s.name}</th>)}</tr></thead>
        <tbody>{metrics.filter(m=>m.toLowerCase().includes(term.toLowerCase())).map(m=><tr key={m}>
          <th>{m}</th><td>{fmt(r.metrics[m],8)}</td>
          {r.sources.map(s=><td key={s.id}>{fmt(s.metrics?.[m],8)}</td>)}
        </tr>)}</tbody></table>
    </div>
  </div>
}

export function Diff({report:r}:{report:Report}) {
  const [changes,setChanges]=useState<Delta[]>()
  const [error,setError]=useState("")
  const [busy,setBusy]=useState(false)
  const [only,setOnly]=useState(false)
  const en=r.lang==="en"
  async function compare(file:File) {
    setBusy(true);setError("");setChanges(undefined);setOnly(false)
    try {
      const base=await readReport(file)
      const rows=await request<Delta[]>(taskPath(r.id)+"/diff",base)
      setChanges((rows||[]).sort((a,b)=>Number(b.regression)-Number(a.regression)))
    } catch(e) {setError(problem(e))}
    finally {setBusy(false)}
  }
  return <section className="diff">
    <label>{en?"Choose a baseline report.json":"选择基线 report.json"}
      <input type="file" accept=".json" disabled={busy} onChange={e=>{
        const file=e.target.files?.[0]
        if(file) compare(file)
      }}/>
    </label>
    {busy && <p role="status">{en?"Comparing…":"正在比较…"}</p>}
    {error && <Notice>{error}</Notice>}
    {changes && <>
      <label className="inline"><input type="checkbox" checked={only} onChange={e=>setOnly(e.target.checked)}/>
        {en?"Regressions only":"只看退化"} ({changes.filter(c=>c.regression).length})
      </label>
      <div className="scroll">
        <table><thead><tr><th>{en?"Metric":"指标"}</th><th>{en?"Baseline":"基线"}</th>
          <th>{en?"Current":"当前"}</th><th>{en?"Change":"变化"}</th></tr></thead>
          <tbody>{changes.filter(c=>!only||c.regression).map(c=><tr key={c.metric} className={c.regression?"error":""}>
            <td>{c.metric} {c.regression && <strong>{en?"Regression":"退化"}</strong>}</td>
            <td>{c.missing==="base"?"—":fmt(c.base,8)}</td>
            <td>{c.missing==="current"?"—":fmt(c.current,8)}</td>
            <td>{c.missing?"—":(c.delta>0?"+":"")+fmt(c.delta,8)}</td>
          </tr>)}</tbody>
        </table>
      </div>
    </>}
  </section>
}

export function Ask({report:r,ai}:{report:Report;ai:boolean}) {
  const en=r.lang==="en"
  const [history,setHistory]=useState<{q:string;a:string}[]>([])
  const [question,write]=useState("")
  const [busy,setBusy]=useState(false)
  const [error,setError]=useState("")
  const id=r.sources[0].id
  async function send() {
    const q=question.trim()
    if(!q || busy) return
    setBusy(true);setError("")
    try {
      const {text}=await request<{text:string}>(taskPath(r.id)+"/ask",{question:q})
      setHistory([{q,a:text},...history]);write("")
    } catch (e) {setError(problem(e))}
    finally {setBusy(false)}
  }
  return <section className="ask">
    <h2>{ai?(en?"Ask about this report":"向模型追问"):(en?"Local commands":"本地查询")}</h2>
    <p>{ai?(en?"Questions use the configured model. Avoid entering sensitive information.":"问题会发送给已配置的模型，请勿输入敏感信息。"):
      (en?"No model configured. Use a read-only command.":"未配置模型，可执行以下只读命令。")}</p>
    <div className="examples">
      {["/stats","/filter "+id+" dns","/frame "+id+" 1","/group "+id+" stream"].map(q=>
        <button key={q} disabled={busy} onClick={()=>write(q)}>{q}</button>)}
    </div>
    <form className="row" onSubmit={e=>{e.preventDefault();send()}}>
      <input aria-label={en?"Question":"问题或命令"} value={question} disabled={busy} required onChange={e=>write(e.target.value)}
        placeholder={ai?(en?"Ask a question or enter a command":"输入问题或只读命令"):"/stats"}/>
      <button className="ts-button" disabled={busy||!question.trim()}><Send/>{busy?(en?"Running…":"查询中…"):(en?"Send":"发送")}</button>
    </form>
    {error && <Notice>{error}</Notice>}
    <div aria-live="polite">{history.map(({q,a},i)=><article key={i}><h3>{q}</h3><pre>{a}</pre></article>)}</div>
  </section>
}
