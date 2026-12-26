import { useEffect, useRef, useState } from "react"
import { ChevronLeft, ChevronRight, FileSearch, X } from "lucide-react"
import { label, fmt, second, request, taskPath, problem, type Finding, type Report, type Query, type Scope } from "./model"
import { CopyLine, Notice, Times } from "./shared"

type Props = { report:Report; online:boolean }
const limit = 30

export function FrameButton({report:r, file,frame,chunk}:{report:Report;file:number;frame:number;chunk:number}) {
  const en = r.lang==="en"
  const modal = useRef<HTMLDialogElement>(null)
  const [text,setText] = useState("")
  const current = useRef<AbortController|null>(null)
  async function inspect() {
    const controller = new AbortController()
    current.current = controller
    setText(en?"Reading frame…":"正在回读原帧…")
    modal.current?.showModal()
    try {
      const data = await request<{text:string}>(taskPath(r.id)+"/frame",{file,frame,chunk},controller.signal)
      if (!controller.signal.aborted) setText(data.text || (en?"Frame not found":"未找到该帧"))
    } catch (e) { if (!controller.signal.aborted) setText(problem(e)) }
  }
  return <>
    <button type="button" onClick={inspect}><FileSearch/>{en?"Inspect frame":"查看原帧"}</button>
    <dialog ref={modal} onClose={()=>current.current?.abort()}>
      <div className="row"><h2>{r.sources.find(s=>s.id===file)?.name} · #{frame}</h2>
        <button className="icon" aria-label={en?"Close":"关闭"} onClick={()=>modal.current?.close()}><X/></button>
      </div>
      <pre>{text}</pre>
    </dialog>
  </>
}

function Evidence({report:r,event:e,online}:Props & {event:Finding}) {
  const en=r.lang==="en"
  const file = r.sources.find(f=>f.id===e.file)
  return <article className="evidence">
    <div className="row">
      <strong className={e.severity}>{label(en,e.severity)} · {e.protocol}</strong>
      <span>{en?"Confidence":"置信度"} {label(en,e.confidence)}</span>
    </div>
    <h2>{e.title || e.rule_id}</h2>
    <small>{e.rule_id}</small>
    <p>{e.detail}</p>
    <dl>
      <dt>{en?"Source":"文件"}</dt><dd>{file?.name || e.file} · {en?"chunk":"分片"} {e.chunk} · #{e.frame}</dd>
      {(e.src || e.dst) && <><dt>{en?"Path":"方向"}</dt><dd>{e.src || "—"} → {e.dst || "—"}</dd></>}
      <dt>{en?"Aligned":"对齐后"}</dt><dd>{second(e.aligned-r.start)} · {label(en,file?.confidence || "none")}</dd>
      <dt>{en?"Raw":"原始"}</dt><dd><Times time={e.time} en={en}/></dd>
    </dl>
    {e.filter && <><small>Wireshark display filter</small><CopyLine text={e.filter} en={en}/></>}
    {online && <FrameButton report={r} {...e}/>}
  </article>
}

function localEvents(r:Report, q:Query, scope?:Scope) {
  return (r.events||[]).filter(e=>
    (!q.file || String(e.file)===q.file) &&
    (!q.rule_id || q.rule_id===e.rule_id) &&
    (!q.protocol || q.protocol.toLowerCase()===e.protocol.toLowerCase()) &&
    (!q.severity || q.severity===e.severity) &&
    (!q.conversation || [e.src,e.dst].sort().join(" ↔ ")===q.conversation) &&
    (!scope || (e.aligned>=scope.from && e.aligned<=scope.to)))
}

// 仅请求当前页外加一条探针，避免对大表做额外 COUNT(*)。切换查询时中止过期请求。
export function Timeline({report:r,online,query,scope,change}:Props & {query:Query;scope?:Scope;change:(q:Query)=>void}) {
  const en = r.lang==="en"
  const [page,setPage] = useState(0)
  const [index,select] = useState(0)
  const [events,setEvents] = useState<Finding[]>([])
  const [error,setError] = useState("")
  const [busy,setBusy] = useState(true)
  const [retry,setRetry] = useState(0)
  const offset=page*limit
  const list = useRef<HTMLDivElement>(null)
  const inspector = useRef<HTMLDivElement>(null)
  useEffect(()=>{
    const abort = new AbortController()
    const params=new URLSearchParams({...query,offset:String(offset),limit:String(limit+1)})
    if(scope) {params.set("from",String(scope.from));params.set("to",String(scope.to))}
    setBusy(true);setError("")
    const result = online ? request<Finding[]>(taskPath(r.id)+"/events?"+params,undefined,abort.signal) :
      Promise.resolve(localEvents(r,query,scope).slice(offset,offset+limit+1))
    result.then(rows=>{
      if (!abort.signal.aborted) {
        setEvents(rows || []); select(0)
        if (list.current) list.current.scrollTop=0
      }
    }).catch(e=>{if (!abort.signal.aborted) setError(problem(e))})
      .finally(()=>{if (!abort.signal.aborted) setBusy(false)})
    return ()=>abort.abort()
  },[online,r,offset,query,scope,retry])
  const protocols=[...new Set([...(r.protocols||[]).map(p=>p.name.toLowerCase()),
    ...(r.events||[]).map(e=>e.protocol.toLowerCase()),query.protocol||""].filter(Boolean))].sort()
  const options = (name:keyof Query,title:string,values:string[][])=>
    <select aria-label={title} value={query[name]||""} onChange={e=>change({...query,[name]:e.target.value})}>
      <option value="">{title}</option>
      {values.map(([key,text])=><option value={key} key={key}>{text}</option>)}
    </select>
  const rules = Object.entries(r.counts||{}).sort((a,b)=>b[1]-a[1])
  const selected = events[index]
  return <div className="timeline">
    <div className="filters">
      {options("severity",en?"All levels":"全部级别",["error","warn","note"].map(s=>[s,label(en,s)]))}
      {options("protocol",en?"All protocols":"全部协议",protocols.map(s=>[s,s]))}
      {options("rule_id",en?"All rules":"全部规则",rules.map(([key,n])=>[key,key+" ("+fmt(n)+")"]))}
      {options("conversation",en?"All conversations":"全部会话",(r.conversations||[]).map(c=>[c.name,c.name]))}
      {r.sources.length>1 && options("file",en?"All captures":"全部文件",r.sources.map(s=>[String(s.id),s.name]))}
      {Object.values(query).some(Boolean) && <button className="bare" onClick={()=>change({})}>{en?"Clear filters":"清空筛选"}</button>}
    </div>
    {error ? <Notice>{error} <button onClick={()=>setRetry(retry+1)}>{en?"Retry":"重试"}</button></Notice> :
      <div className="desk" aria-busy={busy}>
        <section>
          <div className="row pager">
            <span role="status">{busy?(en?"Loading…":"加载中…"):
              (online?(en?"Index":"索引"):(en?"Excerpt":"摘录"))+" · "+(events.length ?
              (offset+1)+" – "+(offset+Math.min(limit,events.length)) : "0")}</span>
            <div className="row">
              <button className="icon" aria-label={en?"Previous page":"上一页"} disabled={busy||page===0} onClick={()=>setPage(page-1)}><ChevronLeft/></button>
              <button className="icon" aria-label={en?"Next page":"下一页"} disabled={busy||events.length<=limit} onClick={()=>setPage(page+1)}><ChevronRight/></button>
            </div>
          </div>
          <div className="queue" ref={list}>
            {events.slice(0,limit).map((e,i)=><button key={i} disabled={busy} aria-current={index===i}
              onClick={()=>{
                select(i)
                if(window.matchMedia("(max-width: 810px)").matches) inspector.current?.scrollIntoView()
              }}>
              <span className={e.severity}>{label(en,e.severity)}</span>
              <span>{e.title||e.rule_id}<small>{e.protocol} · #{e.frame}</small></span>
              <span className="num">{second(e.aligned-r.start)}</span>
            </button>)}
          </div>
        </section>
        <div ref={inspector}>
          {selected ? <Evidence report={r} online={online} event={selected}/> :
            !busy && <p className="empty">{online ? (en?"No matching events":"未找到匹配事件") :
              (en?"No matches in this excerpt":"报告摘录中没有匹配的事件")}</p>}
        </div>
      </div>}
  </div>
}

export function Links({report:r,online}:Props) {
  const en=r.lang==="en"
  if (!r.links?.length) return <p className="empty">{en?"No associations recorded":"未记录跨层关联"}</p>
  return <div className="links">
    <p>{en?"Nearby events do not establish cause.":"时间接近只表示共现，不能据此判定原因。"}</p>
    {r.links.map(({a,b,kind,confidence},i)=><details key={i}>
      <summary>{label(en,kind)} · {en?"Confidence":"置信度"} {label(en,confidence)} · {a.title} / {b.title} · Δ {second(Math.abs(b.aligned-a.aligned))}</summary>
      <div className="desk"><Evidence report={r} online={online} event={a}/><Evidence report={r} online={online} event={b}/></div>
    </details>)}
  </div>
}
