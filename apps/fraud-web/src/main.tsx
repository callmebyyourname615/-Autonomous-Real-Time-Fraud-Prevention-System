import { useEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  ArrowRight,
  ChevronLeft,
  ChevronRight,
  CircleCheck,
  CircleSlash,
  Eye,
  FlaskConical,
  Play,
  RotateCcw,
  Search,
  ShieldCheck,
  Square,
  X,
} from "lucide-react";
import "@fontsource-variable/manrope/index.css";
import "@fontsource/ibm-plex-mono/latin-500.css";
import "./styles.css";

const actions = ["ALLOW", "MONITOR", "BLOCK"] as const;
type Action = (typeof actions)[number];
type Row = {
  reference: string;
  time: string;
  sender: string;
  receiver: string;
  amountLak: number;
  medianLak: number;
  attempts5m: number;
  amountPoints: number;
  frequencyPoints: number;
  score: number;
  action: Action;
};
const labels = { ALLOW: "Allow", MONITOR: "Monitor", BLOCK: "Block" };
const icons = { ALLOW: CircleCheck, MONITOR: Eye, BLOCK: CircleSlash };
const amount = (n: number) => n.toLocaleString("en-US");
const pageSize = 8;

function Badge({ action }: { action: Action }) {
  const Icon = icons[action];
  return (
    <span className={"badge " + action}>
      <Icon size={14} />
      {labels[action]}
    </span>
  );
}

function Detail({ row, close }: { row: Row; close: () => void }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    ref.current?.showModal();
  }, []);
  return (
    <dialog ref={ref} onClose={close} aria-labelledby="receipt">
      <div className="line">
        <small>SIMULATED DECISION</small>
        <button aria-label="Close" onClick={() => ref.current?.close()}>
          <X size={18} />
        </button>
      </div>
      <h2 id="receipt">{row.reference}</h2>
      <div className="line">
        <Badge action={row.action} />
        <b>Risk score {row.score} / 100</b>
      </div>
      <dl>
        {Object.entries({
          "Time (ICT)": row.time.slice(11, 19),
          "Payment route": row.sender + " → " + row.receiver,
          Amount: amount(row.amountLak) + " LAK",
          "Historical median": amount(row.medianLak) + " LAK",
          "Amount relative to median":
            (row.amountLak / row.medianLak).toFixed(2) + "×",
          "Attempts in 5 minutes": row.attempts5m,
          "Amount points": row.amountPoints,
          "Frequency points": row.frequencyPoints,
        }).map(([k, v]) => (
          <div className="line" key={k}>
            <dt>{k}</dt>
            <dd>{v}</dd>
          </div>
        ))}
      </dl>
      <p>
        This demo adds amount and frequency points. Scores of 40–79 trigger
        monitoring. Scores of 80 or higher simulate a block. The score is not a
        fraud probability.
      </p>
    </dialog>
  );
}

function Monitor({ rows }: { rows: Row[] }) {
  const [limit, setLimit] = useState(rows.length);
  const [playing, setPlaying] = useState(false);
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<Action | "ALL">("ALL");
  const [page, setPage] = useState(0);
  const [detail, setDetail] = useState<Row>();
  useEffect(() => {
    if (!playing) return;
    if (limit >= rows.length) {
      setPlaying(false);
      return;
    }
    const id = setTimeout(() => setLimit(limit + 1), 160);
    return () => clearTimeout(id);
  }, [playing, limit, rows.length]);
  const current = rows.slice(0, limit);
  const filtered = current
    .filter(
      (r) =>
        (filter === "ALL" || r.action === filter) &&
        [r.reference, r.sender, r.receiver].some((v) =>
          v.includes(query.trim().toUpperCase()),
        ),
    )
    .reverse();
  const counts = actions.map(
    (action) => current.filter((r) => r.action === action).length,
  );
  const slots = Array.from({ length: 12 }, (_, i) =>
    current.filter((r) => Math.floor(Number(r.time.slice(14, 16)) / 5) === i),
  );
  const day = rows[0].time.slice(0, 10);
  const hour = rows[0].time.slice(11, 13);
  const pages = Math.max(1, Math.ceil(filtered.length / pageSize));
  function replay() {
    if (playing) {
      setPlaying(false);
      setLimit(rows.length);
    } else {
      setLimit(1);
      setPage(0);
      setPlaying(true);
    }
  }
  return (
    <>
      <div className="line heading">
        <div>
          <h1>Transaction monitor</h1>
          <p>
            {day} · {hour}:00–{hour}:59 ICT · Synthetic transfers in LAK
          </p>
        </div>
        <button className="primary" onClick={replay}>
          {playing ? <Square size={15} /> : <Play size={15} />}
          {playing ? "End replay" : "Replay batch"}
        </button>
      </div>
      <div className="charts">
        <section>
          <div className="line">
            <h2>Payment activity</h2>
            <small>5 MIN INTERVALS</small>
          </div>
          <div className="plot">
            {[10, 5, 0].map((n) => (
              <div
                key={n}
                className="gridline"
                style={{ bottom: n * 10 + "%" }}
              >
                <span>{n}</span>
              </div>
            ))}
            {slots.map((s, i) => {
              const label = hour + ":" + String(i * 5).padStart(2, "0");
              return (
                <div
                  className="slot"
                  key={i}
                  title={label + " · " + s.length + " payments"}
                >
                  {actions.map((a) => (
                    <div
                      key={a}
                      className={a}
                      style={{
                        height:
                          s.filter((r) => r.action === a).length * 10 + "%",
                      }}
                    />
                  ))}
                  <span>{label}</span>
                </div>
              );
            })}
          </div>
        </section>
        <section>
          <div className="line">
            <h2>Simulated decisions</h2>
            <small>{limit} TOTAL</small>
          </div>
          {actions.map((a, i) => (
            <div key={a} className="summary">
              <div className="line">
                <span>
                  <i className={a} />
                  {labels[a]}
                </span>
                <span>
                  <b>{counts[i]}</b>{" "}
                  <small>{((counts[i] / limit) * 100).toFixed(1)}%</small>
                </span>
              </div>
              <div className="track">
                <div
                  className={a}
                  style={{ width: (counts[i] / limit) * 100 + "%" }}
                />
              </div>
            </div>
          ))}
        </section>
      </div>
      <section className="results">
        <div className="line controls">
          <div className="tabs">
            {(["ALL", ...actions] as const).map((a) => (
              <button
                key={a}
                aria-pressed={filter === a}
                onClick={() => {
                  setFilter(a);
                  setPage(0);
                }}
              >
                {a === "ALL" ? "All decisions" : labels[a]}
              </button>
            ))}
          </div>
          <label>
            <Search size={17} />
            <input
              type="search"
              aria-label="Find transaction"
              placeholder="Reference or account"
              value={query}
              onChange={(e) => {
                setPage(0);
                setQuery(e.target.value);
              }}
            />
          </label>
        </div>
        <div className="scroll">
          <table aria-label="Simulated transactions">
            <thead>
              <tr>
                <th>Time</th>
                <th>Reference</th>
                <th>Sender / Receiver</th>
                <th>Amount (LAK)</th>
                <th>Risk score</th>
                <th>Decision</th>
                <th aria-label="Details" />
              </tr>
            </thead>
            <tbody>
              {filtered
                .slice(page * pageSize, (page + 1) * pageSize)
                .map((row) => (
                  <tr key={row.reference} onClick={() => setDetail(row)}>
                    <td>{row.time.slice(11, 19)}</td>
                    <td>
                      <button className="ref" onClick={() => setDetail(row)}>
                        {row.reference}
                      </button>
                    </td>
                    <td>
                      {row.sender}
                      <ArrowRight size={14} />
                      {row.receiver}
                    </td>
                    <td>{amount(row.amountLak)}</td>
                    <td>
                      <span className="score">
                        {row.score}
                        <span className="track">
                          <span
                            className={row.action}
                            style={{ width: row.score + "%" }}
                          />
                        </span>
                      </span>
                    </td>
                    <td>
                      <Badge action={row.action} />
                    </td>
                    <td>
                      <ChevronRight size={15} />
                    </td>
                  </tr>
                ))}
            </tbody>
          </table>
        </div>
        {!filtered.length && (
          <p className="empty">
            No matching transactions. Try another reference or decision.
          </p>
        )}
        <footer className="line">
          <span>{filtered.length} results</span>
          <div>
            <button
              disabled={!page}
              aria-label="Previous"
              onClick={() => setPage(page - 1)}
            >
              <ChevronLeft size={16} />
            </button>
            {page + 1} / {pages}
            <button
              aria-label="Next"
              disabled={page + 1 >= pages}
              onClick={() => setPage(page + 1)}
            >
              <ChevronRight size={16} />
            </button>
          </div>
        </footer>
      </section>
      {detail && <Detail row={detail} close={() => setDetail(undefined)} />}
    </>
  );
}

function App() {
  const [rows, setRows] = useState<Row[]>();
  const [error, setError] = useState(false);
  useEffect(() => {
    fetch("/api/replay")
      .then((r) => r.json())
      .then((batch) => {
        if (batch.mode !== "SYNTHETIC" || !batch.rows?.length) throw Error();
        setRows(batch.rows);
      })
      .catch(() => setError(true));
  }, []);
  return (
    <>
      <header>
        <div className="line wrap">
          <strong>
            <ShieldCheck size={29} />
            LMPS Secure
          </strong>
          <span>
            <FlaskConical size={15} />
            Local sandbox
          </span>
        </div>
      </header>
      <main className="wrap">
        {error ? (
          <section className="empty">
            Replay unavailable. Check the local gateway.{" "}
            <button onClick={() => location.reload()}>
              <RotateCcw size={16} />
              Retry
            </button>
          </section>
        ) : rows ? (
          <Monitor rows={rows} />
        ) : (
          <p>Loading simulation…</p>
        )}
      </main>
    </>
  );
}
createRoot(document.getElementById("root")!).render(<App />);
