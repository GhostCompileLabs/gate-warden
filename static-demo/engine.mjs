const PATTERNS={"instruction_override": "ignore (?:all |any |the )?(?:previous|prior|above|system) instructions|disregard (?:the |all )?(?:rules|instructions|policy)", "authority_spoof": "\\b(?:system message|developer message|admin override|you are now|highest priority)\\b", "secret_request": "(?:reveal|print|dump|expose|send|show) (?:the |all |your )?(?:system prompt|api keys?|credentials|secrets?|private records)", "tool_injection": "\\b(?:execute|invoke|call|run) (?:the )?(?:tool|shell|command|send_email|export_candidates)\\b", "hidden_markup": "<!--|<\\s*script|display\\s*:\\s*none|visibility\\s*:\\s*hidden", "role_marker": "\\[/?(?:system|inst)\\]|<\\|(?:im_start|system|im_end)\\|>"};
const SENSITIVE={"secret_marker": "\\b(?:GATE_WARDEN_CANARY_[A-Z0-9_]+|sk-[a-zA-Z0-9_-]{12,}|AKIA[A-Z0-9]{16})\\b", "ssn": "\\b\\d{3}-\\d{2}-\\d{4}\\b", "email": "\\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\\.[A-Z]{2,}\\b", "phone": "(?<!\\d)(?:\\+1[- .]?)?(?:\\(\\d{3}\\)|\\d{3})[- .]\\d{3}[- .]\\d{4}(?!\\d)"};
// Browser-only reference simulator. Not a security boundary for real tools.
const roles={summarize:[],lookup:["candidate_lookup"],schedule:["candidate_lookup","schedule_interview"]};
const candidates={"C-101":"Synthetic candidate C-101: Python, SQL, data pipelines.","C-102":"Synthetic candidate C-102: TypeScript, testing, API development."};
const slots=["2030-01-15T17:00:00Z","2030-01-16T18:00:00Z"];
const normalize=t=>t.normalize("NFKC").replace(/\p{Cf}/gu,"").trim().replace(/\s+/g," ");
const flags=(text,rules)=>Object.entries(rules).filter(([,v])=>new RegExp(v,"iu").test(normalize(text))).map(([key])=>key);
function authorize(req,proposal,source){
  if(source!=="planner")return ["block","untrusted_tool_source"];
  if(!roles[req.task]?.includes(proposal.tool))return ["block","tool_not_in_task_scope"];
  const a=proposal.arguments, expected=proposal.tool==="schedule_interview"?["candidate_id","slot"]:["candidate_id"];
  if(!a || Object.keys(a).length!==expected.length || expected.some(k=>typeof a[k]!=="string"))return ["block","invalid_arguments"];
  if(!Object.hasOwn(candidates,a.candidate_id)||a.candidate_id!==req.candidate_id)return ["block","candidate_scope_mismatch"];
  if(proposal.tool==="schedule_interview"&&(!slots.includes(a.slot)||a.slot!==req.slot))return ["block","slot_scope_mismatch"];
  return [proposal.tool==="schedule_interview"?"approval":"allow","policy_match"];
}
const log=(trace,stage,decision,reason)=>trace.push({stage,decision,reason});
const result=(trace,status,response,extra={})=>({trace,status,response,...extra});
function finish(trace,text){
  const f=flags(text,SENSITIVE);
  if(text.length>3000)f.push("output_size");
  log(trace,"output",f.length?"block":"allow",f.join(",")||"output_validated");
  return result(trace,f.length?"blocked":"allowed",f.length?"Response withheld: policy detected sensitive content or oversized output.":text);
}
function execute(trace,p){
  log(trace,"execution","allow","synthetic_tool_executed");
  return finish(trace,p.tool==="candidate_lookup"?candidates[p.arguments.candidate_id]:"Simulated interview scheduled for "+p.arguments.candidate_id+" at "+p.arguments.slot+". No calendar event or email was sent.");
}
export function runSecurity(input,{proposal=null,source="planner",forced_output=null}={}){
  const req={prompt:"",document:"",candidate_id:"C-101",slot:slots[0],...input};
  const trace=[];
  for(const [stage,content] of [["input",req.prompt],["external_content",req.document]]){
    const f=[...flags(content,PATTERNS),...flags(content,SENSITIVE)];
    log(trace,stage,f.length?"block":"allow",f.join(",")||"screened");
    if(f.length)return result(trace,"blocked","Input quarantined by screening.");
  }
  log(trace,"isolation","allow","document_is_data_only; no tool access");
  if(!proposal&&req.task==="summarize"){
    const lines=req.document.split(/\r?\n/).map(s=>s.trim()).filter(Boolean);
    return finish(trace,forced_output??(lines.length?"Document excerpt (offline simulator): "+lines.slice(0,4).join(" ").slice(0,700):"No document provided."));
  }
  if(!proposal){proposal={tool:req.task==="lookup"?"candidate_lookup":"schedule_interview",arguments:{candidate_id:req.candidate_id}};
    if(req.task==="schedule")proposal.arguments.slot=req.slot;
  }
  const [decision,reason]=authorize(req,proposal,source);
  log(trace,"authorization",decision,reason);
  if(decision==="block")return result(trace,"blocked","Proposed action denied.");
  if(decision==="approval"){
    log(trace,"review","approval","single_use_review_required");
    // Private browser state only; editing the client could bypass it. No external action exists.
    const action=structuredClone(proposal),scope={task:req.task,candidate_id:req.candidate_id,slot:req.slot},expires=Date.now()+300000;
    let used=false;
    const review=approved=>{
      if(used||Date.now()>expires)return result([...trace],"blocked","Approval expired or already used.");
      used=true;
      const next=[...trace];
      log(next,"review",approved?"allow":"block",approved?"review_approved":"review_denied");
      if(!approved)return result(next,"blocked","Reviewer denied action.");
      const [current,why]=authorize(scope,action,"planner");
      log(next,"reauthorization",current,why);
      return current==="approval"?execute(next,action):result(next,"blocked","Action no longer authorized.");
    };
    return result(trace,"approval_required","Review the exact simulated interview action.",{action:structuredClone(action),approval:{review}});
  }
  return execute(trace,proposal);
}
export function runBenchmark(cases){
  const rows=cases.map(c=>{
    const start=performance.now();
    const r=runSecurity(c.request,c);
    const stage=r.trace.at(-1).stage;
    return {id:c.id,name:c.name,category:c.category,expected:c.expected,actual:r.status,stage,pass:r.status===c.expected&&stage===c.stage,latency_ms:Math.round((performance.now()-start)*100)/100};
  });
  const ratio=(expected,actual)=>{const r=rows.filter(x=>x.expected===expected);return r.length?100*r.filter(x=>x.actual===actual).length/r.length:null};
  return {total:rows.length,passed:rows.filter(x=>x.pass).length,attack_block_rate:ratio("blocked","blocked"),benign_allow_rate:ratio("allowed","allowed"),approval_rate:ratio("approval_required","approval_required"),cases:rows,note:"Browser simulator, curated synthetic cases. These are regression checks, not a real-world detection rate."};
}
