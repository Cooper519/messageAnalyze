import { useState } from "react"
import { AlertTriangle, Download } from "lucide-react"
import { bytes, fmt, second, taskPath, type Query, type Result, type Scope } from "./model"
import { Times } from "./shared"
import { Traffic } from "./Traffic"
import { Links, Timeline } from "./Timeline"
import { Ask, Compare, Diff, Protocols } from "./Explore"

export function Dashboard({result,online,ai}:{result:Result; online:boolean; ai:boolean}) {
  const {report:r,summary}=result
  const en=r.lang==="en"
  const [active,setActive]=useState("events")
  const [scope,setScope]=useState<Scope>()
  const [query,setQuery]=useState<Query>({})
  const counts=Object.entries(r.counts||{}).sort((a,b)=>b[1]-a[1])
  const total=counts.reduce((sum,[,n])=>sum+n,0)
  const warnings=[...(r.warnings||[])]
  if(r.disabled?.length) warnings.push((en?"Disabled rules: ":"已禁用规则：")+r.disabled.join(", "))
  function jump(q:Query){ setActive("events");setQuery(q) }
  const tabs=[
    ["events",en?"Timeline":"事件时间线"], ["links",en?"Associations":"跨层关联"],
    ["protocols",en?"Protocols & peers":"协议与会话"],["files",en?"Files & metrics":"文件与指标"],
    ...(summary ? [["summary",en?"AI summary":"AI 摘要"]] : []),
    ...(online ? [["diff",en?"Baseline":"基线对比"],["ask",ai?(en?"Ask":"AI 追问"):(en?"Query":"只读查询")]] : []),
  ]
  const stats=[
    [en?"Packets":"数据包",fmt(r.metrics.packets)], [en?"Volume":"报文总量",bytes(r.metrics.bytes)],
    [en?"Duration":"抓包时长",second(r.end-r.start)], [en?"Events":"事件总数",fmt(total)],
    [en?"DNS P95":"DNS P95",r.metrics["dns.rtt_p95_ms"]!=null?fmt(r.metrics["dns.rtt_p95_ms"])+" ms":"—"],
    [en?"TCP retransmission":"TCP 重传率",r.metrics["tcp.retransmission_rate"]!=null?fmt(r.metrics["tcp.retransmission_rate"]*100,3)+"%":"—"],
  ]
  return <main className="dashboard">
    <div className="row heading">
      <div>
        <h1 className="ts-title">{r.sources[0].name}{r.sources.length>1 && (en?" and "+(r.sources.length-1)+" more":" 等 "+r.sources.length+" 份抓包")}</h1>
        <small>{en?"Aligned start":"对齐起点"} <Times time={r.start} en={en}/></small>
      </div>
      {online && <div className="downloads">
        {["html","md","json"].map(ext=><a key={ext} download={"report."+ext} href={"/api/"+taskPath(r.id)+"/report."+ext}>
          <Download/>{ext.toUpperCase()}</a>)}
      </div>}
    </div>
    {warnings.length>0 && <details className="warnings">
      <summary><AlertTriangle/>{en?"Analysis notes":"分析提示"} ({warnings.length})</summary>
      {warnings.map((w,i)=><p key={i}>{w}</p>)}
    </details>}
    <div className="stats">{stats.map(([name,value])=><div key={name}><span>{name}</span><strong>{value}</strong></div>)}</div>
    <div className="summaries">
      <Traffic report={r} scope={scope} change={s=>{setScope(s);setActive("events")}}/>
      <section className="rank">
        <h2>{en?"Most frequent rules":"高频事件"}</h2>
        {counts.length ? counts.slice(0,5).map(([name,n])=>
          <button key={name} title={name} onClick={()=>{setScope(undefined);jump({rule_id:name})}}>
            <span>{name}</span><strong>{fmt(n)}</strong><i style={{width:(n/counts[0][1]*100)+"%"}}/>
          </button>) : <p>{en?"No events recorded":"未记录事件"}</p>}
      </section>
    </div>
    <nav aria-label={en?"Reports":"报告视图"}>
      {tabs.map(([key,title])=><button key={key} aria-current={active===key} onClick={()=>setActive(key)}>{title}</button>)}
    </nav>
    <div className="content">
      <div hidden={active!=="events"}>
        <Timeline key={JSON.stringify([scope,query])} report={r} online={online} scope={scope} query={query} change={setQuery}/>
      </div>
      {active==="links" && <Links report={r} online={online}/>}
      {active==="protocols" && <Protocols report={r} jump={q=>{setScope(undefined);jump(q)}}/>}
      {active==="files" && <Compare report={r} online={online}/>}
      {summary && active==="summary" && <pre className="summary">{summary}</pre>}
      {online && <div hidden={active!=="diff"}><Diff report={r}/></div>}
      {online && <div hidden={active!=="ask"}><Ask report={r} ai={ai}/></div>}
    </div>
    <footer>{r.engine} · {r.created} · {r.schema}</footer>
  </main>
}
