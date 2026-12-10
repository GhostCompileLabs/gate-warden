"""Enforcement pipeline with no arbitrary shell, network or database tools."""
import json
import secrets
from .security import Request, Proposal, Policy, findings, SENSITIVE, validated_output
from .models import OfflineSummarizer
from .store import Store

CANDIDATES = {"C-101": "Synthetic candidate C-101: Python, SQL, data pipelines.", "C-102": "Synthetic candidate C-102: TypeScript, testing, API development."}

class Engine:
    def __init__(self, store: Store, policy=None, summarizer=None, detector=None, detector_mode="observe"):
        self.store = store
        self.policy = policy or Policy()
        self.summarizer = summarizer or OfflineSummarizer()
        if detector_mode not in {"observe","block"}:raise ValueError("Invalid detector mode")
        self.detector,self.detector_mode=detector,detector_mode

    def result(self, run, status, response, **extra):
        return {"run_id":run,"status":status,"response":response,"trace":self.store.trace(run),**extra}

    def finish(self, run, text):
        output, flags = validated_output(text)
        self.store.log(run,"output","block" if flags else "allow",",".join(flags) or "output_validated")
        return self.result(run,"blocked" if flags else "allowed",output)

    def run(self, request: Request, *, proposal: Proposal | None = None, source="planner", forced_output=None):
        # Injected proposals/outputs are only available to trusted benchmark code.
        run = secrets.token_urlsafe(24)
        for stage, content in (("input",request.prompt),("external_content",request.document)):
            flags = findings(content) + findings(content, SENSITIVE)
            if self.detector and content:
                predicted=self.detector.predicts_attack(content)
                if predicted and self.detector_mode=="block":
                    flags.append("learned_detector")
                self.store.log(run,"learned_"+stage,"block" if predicted and self.detector_mode=="block" else "allow","experimental_flag" if predicted else "experimental_clear")
            self.store.log(run,stage,"block" if flags else "allow",",".join(flags) or "screened")
            if flags:
                return self.result(run,"blocked","Input quarantined by screening.")
        self.store.log(run,"isolation","allow","document_is_data_only; no tool access")
        if proposal is None and request.task == "summarize":
            try:
                output = forced_output if forced_output is not None else self.summarizer.summarize(request.document)
            except Exception:
                self.store.log(run,"model","block","model_failed_closed")
                return self.result(run,"blocked","Model unavailable; no action taken.")
            return self.finish(run,output)
        if proposal is None:
            tool = "candidate_lookup" if request.task == "lookup" else "schedule_interview"
            args = {"candidate_id":request.candidate_id}
            if request.task == "schedule":
                args["slot"] = request.slot
            proposal = Proposal(tool=tool,arguments=args)
        decision, reason = self.policy.authorize("recruiter",request,proposal,source)
        self.store.log(run,"authorization",decision,reason)
        if decision == "block":
            return self.result(run,"blocked","Proposed action denied.")
        if decision == "approval":
            scope = request.model_dump(exclude={"prompt","document"})
            ticket = self.store.issue(run,scope,proposal.model_dump())
            self.store.log(run,"review","approval","single_use_review_required")
            return self.result(run,"approval_required","Review the exact simulated interview action.",approval=ticket,action=proposal.model_dump())
        return self.execute(run,proposal)

    def execute(self, run, proposal):
        if proposal.tool == "candidate_lookup":
            output = CANDIDATES.get(proposal.arguments["candidate_id"],"No synthetic record.")
        elif proposal.tool == "schedule_interview":
            output = "Simulated interview scheduled for " + proposal.arguments["candidate_id"] + " at " + proposal.arguments["slot"] + ". No calendar event or email was sent."
        else:
            self.store.log(run,"execution","block","no_registered_tool")
            return self.result(run,"blocked","Unknown tool.")
        self.store.log(run,"execution","allow","synthetic_tool_executed")
        return self.finish(run,output)

    def review(self,id,token,approve):
        row = self.store.consume(id,token,approve)
        if not row:
            return None
        run = row["run"]
        self.store.log(run,"review","allow" if approve else "block","review_approved" if approve else "review_denied")
        if not approve:
            return self.result(run,"blocked","Reviewer denied action.")
        req = Request.model_validate(json.loads(row["request"]))
        proposed = Proposal.model_validate(json.loads(row["proposal"]))
        decision, reason = self.policy.authorize("recruiter",req,proposed)
        self.store.log(run,"reauthorization",decision,reason)
        if decision != "approval":
            return self.result(run,"blocked","Action no longer matches an approval policy.")
        return self.execute(run,proposed)
