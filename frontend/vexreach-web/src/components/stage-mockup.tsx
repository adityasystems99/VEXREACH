import { ArrowUpRight, Check, Circle, Clock3, Sparkles, Users } from "lucide-react";

interface StageMockupProps {
  stage: number;
}

const lessonItems = [
  { title: "Ask better product questions", done: true },
  { title: "Build a clean cohort view", done: true },
  { title: "Tell the story in 5 slides", done: false },
];

export function StageMockup({ stage }: StageMockupProps) {
  if (stage === 1) {
    return (
      <div className="mini-window">
        <div className="mini-window__top"><span /><span /><span /><small>LEARNING PATH</small></div>
        <div className="learning-progress"><span style={{ width: "68%" }} /></div>
        <div className="mini-window__content">
          <div className="mock-label">YOUR MODULES <span>04 / 06</span></div>
          {lessonItems.map((item) => (
            <div className="lesson-row" key={item.title}>
              <span className={item.done ? "lesson-check lesson-check--done" : "lesson-check"}>
                {item.done ? <Check size={12} /> : <Circle size={12} />}
              </span>
              <span>{item.title}</span>
              {item.done && <small>DONE</small>}
            </div>
          ))}
          <div className="mentor-note"><Sparkles size={14} /><span><b>Mentor review</b><br />Your breakdown is clear. Add one counter-example.</span></div>
        </div>
      </div>
    );
  }
  if (stage === 2) {
    return (
      <div className="mini-window">
        <div className="mini-window__top"><span /><span /><span /><small>CAREER SPRINT · WEEK 02</small></div>
        <div className="mini-window__content sprint-board">
          <div className="sprint-head"><div><small>THIS WEEK&apos;S BRIEF</small><h3>Find the activation gap</h3></div><span className="sprint-badge">IN REVIEW</span></div>
          <p>Map the first 7 days, identify one drop-off, and pitch a test the team can run next week.</p>
          <div className="sprint-task"><Check size={14} /><span>Funnel map</span><small>SHIPPED</small></div>
          <div className="sprint-task sprint-task--active"><Clock3 size={14} /><span>Opportunity memo</span><small>YOUR TURN</small></div>
          <div className="sprint-footer"><span>Mentor · Priya N.</span><span>3 days left <ArrowUpRight size={13} /></span></div>
        </div>
      </div>
    );
  }
  if (stage === 3) {
    return (
      <div className="mini-window">
        <div className="mini-window__top"><span /><span /><span /><small>CAPSULE · NORTHSTAR</small></div>
        <div className="mini-window__content capsule-board">
          <div className="capsule-title"><div><small>GROWTH POD</small><h3>Week 06 · Ship review</h3></div><span className="capsule-live"><i /> LIVE</span></div>
          <div className="team-row"><span className="avatar avatar--violet">AM</span><div><b>Aarav</b><small>Churn dashboard</small></div><span className="team-status">SHIPPED</span></div>
          <div className="team-row"><span className="avatar avatar--peach">SK</span><div><b>Sam</b><small>Interview synthesis</small></div><span className="team-status">REVIEW</span></div>
          <div className="team-row"><span className="avatar avatar--mint">JL</span><div><b>Jules</b><small>Pricing test brief</small></div><span className="team-status">BUILDING</span></div>
          <div className="capsule-footer"><Users size={14} /> 3 people · 1 shared outcome</div>
        </div>
      </div>
    );
  }
  return (
    <div className="proof-stack">
      <div className="proof-card proof-card--back"><span>MENTOR VERIFIED</span><b>Experiment design</b><small>Priya N. · Product Lead</small></div>
      <div className="proof-card proof-card--middle"><span>TEAM SHIPPED</span><b>Churn dashboard</b><small>Northstar · 3-person capsule</small></div>
      <div className="proof-card proof-card--front"><div className="proof-card__check"><Check size={16} /></div><span>PROOF OF WORK</span><b>Work, not just potential.</b><small>Reviewed · Measured · Yours</small><div className="proof-card__tags"><i>SQL</i><i>Analytics</i><i>Product</i></div></div>
    </div>
  );
}
