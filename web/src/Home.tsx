import { useRef, useState, type FormEvent } from "react"
import {
  Activity, ArrowRight, Clock3, FileJson2, FilePlus2, FileUp, FolderOpen, Plus, X,
} from "lucide-react"
import { bytes, problem, request, type Result, type Status } from "./model"
import { CopyLine, Notice } from "./shared"

type Input = { file: File; role: string; offset: string }
const profiles = {
  eco: ["节能","逐个分析文件，降低解析进程优先级"],
  balanced: ["均衡","按 CPU 核心数分配，最多并行 4 路"],
  fast: ["快速","多核并行，适合专用测试机"],
}

export function Home({status, open, load, done, running, busy}: {
  status?:Status; open:()=>void; load:(id:string)=>void; done:(r:Result)=>void
  running:(active:boolean)=>void; busy:boolean
}) {
  const [inputs,setInputs] = useState<Input[]>([])
  const [profile,setProfile] = useState<keyof typeof profiles>("balanced")
  const [dragging,drag] = useState(false)
  const [error,setError] = useState("")
  const controller = useRef<AbortController|null>(null)
  const picker = useRef<HTMLInputElement>(null)
  const active = Boolean(controller.current)
  function add(files: FileList) {
    if (busy) return
    const incoming = [...files]
    if (incoming.some(f=>!(/\.pcap(ng)?$/i.test(f.name)) || !f.size)) {
      setError("请选择非空的 .pcap 或 .pcapng 文件")
      return
    }
    setInputs([...inputs,...incoming.map(file=>({file,role:"",offset:""}))])
    setError("")
  }
  function change(i:number, value:Partial<Input>) {
    setInputs(inputs.map((f,n)=>i===n ? {...f,...value} : f))
  }
  async function submit(e:FormEvent<HTMLFormElement>) {
    e.preventDefault()
    if (!inputs.length || busy || controller.current || !status?.engine) return
    const form = new FormData(e.currentTarget)
    if (!(form.get("rule_file") as File)?.name) form.delete("rule_file")
    form.set("profile",profile)
    form.set("summary",String(form.has("summary")))
    inputs.forEach(({file,role,offset})=>{
      form.append("roles",role.trim()); form.append("offsets",offset)
      form.append("files",file)
    })
    const job = new AbortController()
    controller.current = job
    setError("")
    running(true)
    try { done(await request<Result>("analyze",form,job.signal)) }
    catch (e) { setError(job.signal.aborted ? "分析已取消，可重新开始。" : problem(e)) }
    finally { controller.current=null; running(false) }
  }

  return <main className="home">
    <div className="row intro">
      <h1 className="ts-title">分析抓包</h1>
      <button className={status&&!status.engine?"ts-button":""} onClick={open} disabled={busy}><FileJson2/>打开报告</button>
    </div>
    <div className="landing">
      <form onSubmit={submit} className="ingest">
        <fieldset disabled={busy}>
          <input ref={picker} hidden type="file" accept=".pcap,.pcapng" multiple
            onChange={e=>{if(e.target.files) add(e.target.files); e.target.value=""}}/>
          <div className={dragging?"dropping drag":"dropping"}
            onDragOver={e=>{e.preventDefault();drag(!busy)}} onDragLeave={()=>drag(false)}
            onDrop={e=>{e.preventDefault();drag(false);add(e.dataTransfer.files)}}>
            {inputs.length===0 ?
              <button className="dropzone" type="button" onClick={()=>picker.current?.click()}>
                <FileUp size={44} strokeWidth={1.4}/>
                <strong>拖入抓包文件，或点击选择</strong>
                <span>支持多个 .pcap、.pcapng 文件</span>
              </button> :
              <div className="selected-files">
                <div className="row">
                  <h2>{inputs.length} 个文件 · {bytes(inputs.reduce((n,f)=>n+f.file.size,0))}</h2>
                  <button type="button" onClick={()=>picker.current?.click()}><Plus/>添加文件</button>
                </div>
                <datalist id="roles">{["controller","agent","ap","sta","wan","lan"].map(r=><option key={r}>{r}</option>)}</datalist>
                {inputs.map(({file,role,offset},i)=><div key={i} className="file-row">
                  <div><strong>{file.name}</strong><small>{bytes(file.size)}</small></div>
                  <label>角色<input value={role} list="roles" placeholder="可选" onChange={e=>change(i,{role:e.target.value})}/></label>
                  <label>偏移 (ms)<input value={offset} type="number" step="any" placeholder="自动" onChange={e=>change(i,{offset:e.target.value})}/></label>
                  <button type="button" className="icon" aria-label={"移除 "+file.name} onClick={()=>setInputs(inputs.filter((_,j)=>j!==i))}><X/></button>
                </div>)}
              </div>}
          </div>
          <div className="options">
            <div>
              <h3>资源占用</h3>
              <div className="segments">
                {(Object.keys(profiles) as (keyof typeof profiles)[]).map(p=>
                  <button type="button" key={p} aria-pressed={p===profile} onClick={()=>setProfile(p)}>{profiles[p][0]}</button>)}
              </div>
              <small>{profiles[profile][1]}</small>
            </div>
            <label>报告语言<select name="lang"><option value="zh">中文</option><option value="en">English</option></select></label>
          </div>
          <details className="options-more">
            <summary>规则与 AI 摘要</summary>
            <label>内置规则集
              <select name="rules" defaultValue="default">
                <option value="default">默认</option>
                <option value="dns">DNS</option>
                <option value="tcp">TCP</option>
                <option value="wifi">Wi-Fi</option>
                <option value="mesh">EasyMesh</option>
              </select>
            </label>
            <label>自定义规则（YAML 或 JSON，上传后优先使用文件）<input type="file" accept=".yml,.yaml,.json" name="rule_file"/></label>
            <label className="inline"><input name="summary" type="checkbox" disabled={!status?.ai}/>
              {status?.ai?"将报告交给已配置的模型生成摘要":"未配置模型，跳过 AI 摘要"}
            </label>
          </details>
        </fieldset>
        {error && <Notice dismiss={()=>setError("")}>{error}</Notice>}
        <div className="submit row">
          {active?<><span role="status">正在上传并分析 {inputs.length} 个文件…</span>
            <button type="button" onClick={()=>controller.current?.abort()}>取消分析</button></> :
            <><span>{!status ? "正在连接本地服务…" : !status.engine ? "启动分析需要 tshark" : "服务退出后，查看原帧需重新导入。"}</span>
              <button className="ts-button" disabled={busy||!inputs.length||!status?.engine}>开始分析<ArrowRight/></button></>}
        </div>
      </form>

      <aside className="recent">
        <h2><Clock3/>最近任务</h2>
        {status && !status.tasks?.length && <p>尚无任务。已有分析结果？可直接打开本机的 report.json。</p>}
        {status?.tasks?.map(t=><button className="history" key={t.id} disabled={busy} onClick={()=>load(t.id)}>
          <FolderOpen/><span>{t.name}<small>{new Date(t.created).toLocaleString()}</small></span>
        </button>)}
        {status && !status.engine && <div className="engine">
          <h2><Activity/>未找到 tshark</h2>
          <p>安装 Wireshark 时勾选 TShark，或将 TSHARK_PATH 指向可执行文件。重启服务后再分析。</p>
          <CopyLine text="packetlab doctor"/>
        </div>}
        {status?.warnings?.length ? <details>
          <summary>环境提示 ({status.warnings.length})</summary>
          {status.warnings.map((w,i)=><p key={i}>{w}</p>)}
        </details> : null}
        {!!status?.tasks?.length && <button className="bare" disabled={busy} onClick={open}><FilePlus2/>打开本机 report.json</button>}
      </aside>
    </div>
  </main>
}
