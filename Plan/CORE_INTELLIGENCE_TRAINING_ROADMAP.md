# แผนพัฒนาและฝึกสอน LMPS Secure Core ระดับ Advanced (Master Intelligence Roadmap)

> [!NOTE]
> แผนนี้ถูกออกแบบบนโครงสร้างจริงที่รันอยู่แล้วบน `app01` (`PostgreSQL`, `ClickHouse`, `Redis`, `Kafka`, `Grafana`, `shadow-worker`, `MonitorPortal`, `WAHA WhatsApp`) โดยยึดหลัก **Zero-PII**, **Zero-Leakage**, และ **Safety-First (`ALERT_ONLY` → Champion/Challenger → Maker-Checker)** ในทุกขั้นตอน

## สถานะการดำเนินการตามแผน (อัปเดต Delivery 72 — 2026-12-26)

| เฟส | รายการหลักตามแผน | สถานะ | โมดูล / Delivery ที่สร้างจริง |
|---|---|---|---|
| **Phase 0** | 41 กฎ + 27 ธนาคาร + 21-day Historical & Live Online Self-Training + `EASYTAX` Excluded | ✅ เสร็จสมบูรณ์ (Live) | `core_training.go` (Delivery 62–63) |
| **Phase 1** | Behavioral Fingerprint v2 (24h clock, p95, Corridor, Bot CV) + Merchant Auto-Discovery + Maker-Checker Approve + Live Inquiry Ingest (`R016, R046–R048`) | ✅ เสร็จสมบูรณ์ | `core_fingerprint_v2.go`, `core_member_signals.go`, `POST /training/candidates/:prefix/approve` (Delivery 64, 72) |
| **Phase 2** | ClickHouse Feature Store + Auto-Auth + Materialized Views (`mv_corridor_hourly`, `mv_rule_daily`) + 35-Feature Snapshots + Redis Hot State (`:6379`) | ✅ เสร็จสมบูรณ์ | `core_redis_state.go`, `sync-features-clickhouse.sh` (Delivery 64, 72) |
| **Phase 3** | Unsupervised 256-Tree Isolation Forest (`A002`) + Per-Corridor Robust MAD Z-Score + Cold-Start Peer Ceiling (`A003`) + Zero-Skew Guard | ✅ เสร็จสมบูรณ์ (Live) | `core_ml_iforest.go`, `core_sharp_detector.go` (Delivery 65–66, 70–71) |
| **Phase 4** | 2-Hop Decaying Graph Risk Propagation (`R008, R043, R045, C004`) + Smurfing & 10m Cross-Bank Bridge (`A004`) + Tactical Detectors (`A006–A008`) | ✅ เสร็จสมบูรณ์ (Live) | `core_graph_ppr.go`, `core_sharp_detector.go`, `core_tactical_ensemble.go` (Delivery 65, 70–71) |
| **Phase 5** | Supervised Active-Learning (`75/25` Walk-Forward + Champion/Challenger) + 5-Brain Meta-Ensemble (`A005`) + `#labels` Live Sync + Uncertainty Sampling Top-20 Queue + Concise Lao Fact Explanations | ✅ เสร็จสมบูรณ์ | `core_ml_supervised.go`, `core_tactical_ensemble.go`, `core_alert_facts.go`, `GET /training/review-queue` (Delivery 67–72) |
| **Phase 6** | 24/7 `ai-trainer` Daemon + PSI Drift & Alert-Spike Auto-Rollback Guard + Grafana (`:3001`) Live AI Dashboard + Member Bank Intelligence Feed (`R011–R013, R031, R035, R049–R050, C008` — ครบ `58/58` กฎ) | ✅ เสร็จสมบูรณ์ | `start-ai-trainer-24x7.sh`, `setup-grafana-dashboard.sh`, `POST /ingest/signals`, `core_member_signals.go` (Delivery 65, 70, 72) |

---

## 1. สถานะปัจจุบัน (Phase 0 — Live บน `app01` แล้ววันนี้)

| ความสามารถ | สถานะปัจจุบัน (Delivery 62) | จุดที่ยังเป็นช่องว่าง (Target สำหรับ Phase 1–6) |
|---|---|---|
| **Rule Engine** | 41/58 กฎทำงาน 24/7 + ครบ 27 ธนาคารสมาชิก (`EASYTAX` ตัดออกแล้ว) | 4 กฎ Inquiry (`R016, R046, R047, R048`) ยังไม่ได้ต่อ Live Inquiry Stream |
| **Behavioral Baseline** | 21-day Historical + Live Online Self-Training (`shadow-baseline-v1.json.gz`) | ยังเป็นค่า Median/Pair พื้นฐาน ยังไม่มี 24-Hour Clock Fingerprint และ Peer-Group |
| **Feedback Loop** | `#lists` (`R001, R009, R010, C003`) + `FALSE_POSITIVE ≥ 2x` auto-allowlist | ยังไม่มี Feature Snapshot ณ เวลาเกิดเหตุ และยังไม่เข้าสู่ ML Training Pipeline |
| **ML / AI Scoring** | ยังเป็น Rule Score (0–100) แบบ Deterministic ล้วน | ยังไม่มี Unsupervised Anomaly Detection และ Supervised LightGBM + SHAP ภาษาลาว |
| **Graph & Mule Ring** | `R041/R042/C006` (rolling) + `R044` (daily 2-core) | ยังไม่มี Risk Propagation (PPR) ที่ปลดล็อก `R008, R043, R045, C004` |
| **Infra ที่พร้อมอยู่แล้ว** | `fraud-clickhouse`, `fraud-redis`, `fraud-kafka`, `fraud-grafana` รันรออยู่แล้ว | ยังไม่ได้ดึงมาใช้เป็น Feature Store, Real-Time Scorer และ Drift Dashboard |

---

## 2. สถาปัตยกรรมเป้าหมาย (Hybrid Rules + ML + Graph + Active Learning)

```mermaid
flowchart LR
  subgraph Ingest["1. Live Multi-Stream Ingest"]
    TX["Transfer Stream (PG / Kafka)"]
    INQ["Inquiry Stream (Pre-Fraud)"]
    REV["Reversal & Error Stream"]
  end

  subgraph Store["2. Feature & Memory Layer (app01)"]
    RD["Redis (:6379) Real-Time Velocity & Entity Risk"]
    CH["ClickHouse (:8123) 90d Feature Store & Graph"]
    PG["PostgreSQL Alerts, Cases & Verified Labels"]
  end

  subgraph Brain["3. Hybrid Core Brain (< 15ms)"]
    R45["Layer A: Deterministic Rules (45+ Rules)"]
    ML1["Layer B: Unsupervised Anomaly (Isolation Forest / Z-Score)"]
    ML2["Layer C: Supervised ML (LightGBM + Calibration + SHAP)"]
    GR["Layer D: Graph Risk Propagation (Mule Rings / PPR)"]
  end

  subgraph Action["4. Human-in-the-Loop & Ops"]
    MP["MonitorPortal (#alerts, #cases, #lists, #labels)"]
    WA["WAHA WhatsApp (Plain Lao + SHAP Reasons)"]
    GF["Grafana (:3001) Precision, FP Rate & Drift"]
  end

  TX & INQ & REV --> RD & CH
  RD & CH --> R45 & ML1 & ML2 & GR
  R45 & ML1 & ML2 & GR --> PG
  PG --> MP & WA & GF
  MP -->|"Verified Labels & Lists"| PG
  PG -->|"Weekly Retrain + Replay Gate"| ML1 & ML2 & GR
```

---

## 3. แผนพัฒนาแบบละเอียด 6 เฟส (เรียงตามความคุ้มค่าและทำได้จริงทันที)

### Phase 1: เชื่อม Live Inquiry Stream + ยกระดับ Behavioral Fingerprint (สัปดาห์ที่ 1–2)
**เป้าหมาย:** ปิดจุดบอด Pre-Fraud (จับคนร้ายตั้งแต่ตอนสแกนหาบัญชีเหยื่อก่อนโอนจริง) และลด False Positive จากบัญชีปกติที่พฤติกรรมต่างเวลา

1. **ต่อ Live `Inquiry` Stream เข้า `shadow-worker` (ปลดล็อก 4 กฎที่เขียนเสร็จแล้วแต่ยังไม่ได้รับข้อมูลสด)**
   - เพิ่ม intake ของตาราง `inquiry` เข้า `fraud_ingest` (หรือ Kafka topic `lmps.inquiries`) เพื่อป้อนเข้า `Wave3Evaluator.EvaluateInquiry(...)` แบบ Real-time
   - ปลดล็อก **`R016`** (ยิงเช็กชื่อถี่), **`R046`** (สแกนสุ่มหลายบัญชี), **`R047`** (บัญชีปลายทางตอนโอนไม่ตรงกับตอนเช็กชื่อ — ตัวจับ Man-in-the-Middle/Tampering ที่แม่นที่สุด), และ **`R048`** (ยิงเช็กผิดพลาดรัวๆ พร้อม Bank-Outage Circuit Breaker)
2. **อัปเกรด Baseline จาก Median เดี่ยว → Rich Per-Account Behavioral Profile v2**
   - **24-Hour Activity Histogram (`hourBuckets[24]`)**: จำ "นาฬิกาชีวิต" ของแต่ละบัญชี (เช่น ร้านอาหารกลางคืนโอน 01:00 ทุกวัน ≠ ATO แต่พนักงานออฟฟิศที่ไม่เคยโอนหลัง 22:00 โอน 02:30 = เสี่ยงสูงมาก) → ลด FP ของ `R029` และ `C002` อย่างมหาศาล
   - **Amount Quantiles (`p50`, `p95`, `p99`, `IQR`) แทน Median อย่างเดียว**: รองรับบัญชีที่มียอดโอนหลากหลายช่วงได้ดีขึ้น
   - **Corridor Profile (`fromMember -> toMember`)**: จำธนาคารที่ลูกค้าเคยโอนข้ามไปเป็นประจำ (โอนข้ามไปธนาคารที่ไม่เคยใช้ + ยอดพุ่ง + กลางดึก = สัญญาณ ATO ที่คมกว่าเดิม)
   - **Smart Bot Entropy (อัปเกรด `R018`)**: คำนวณ Shannon Entropy + Coefficient of Variation ของช่องว่างเวลา (จับบอทที่สุ่มหน่วงเวลา 2–5 วินาทีหลอก `R018` เดิมได้)
3. **Smart Merchant / Payroll Auto-Discovery (ลด Noise อัตโนมัติแบบมีคนคุม)**
   - งาน Batch วิเคราะห์รายวันเพื่อหาบัญชีที่เข้าข่าย **ร้านค้า/บัญชีจ่ายเงินเดือน/หน่วยงานรัฐ** (เช่น สัดส่วน QR > 85%, โอนเข้าเวลาทำการ, ไม่มี Rapid Pass-through ออกทันที, อัตราการแจ้งโกง = 0)
   - ส่งชื่อ Hash เข้าคิว **`#approvals`** ให้ Admin กดอนุมัติ (Maker-Checker) เป็น Allowlist — **ห้ามยกเว้นอัตโนมัติโดยไม่ผ่านคน** เพื่อป้องกันมิจฉาชีพปลอมตัวเป็นร้านค้า

---

### Phase 2: ClickHouse Feature Store + Frozen Feature Snapshots (สัปดาห์ที่ 2–3)
**เป้าหมาย:** สร้างคลังข้อมูลระดับ Production เพื่อเทรน AI โดย **ไม่ทำให้ PostgreSQL หลักช้าลง** และ **ไม่เกิด Data Leakage**

1. **เปิดใช้ `fraud-clickhouse` (`:8123`) เป็น 90-Day Analytical Feature Store**
   - ซิงค์ Zero-PII observations (Transfer + Inquiry + Reversal) เข้า ClickHouse แบ่ง Partition รายวัน (`ReplacingMergeTree`)
   - สร้าง Materialized Views สำหรับสถิติระดับ **Corridor (คู่ธนาคาร)**, **รายชั่วโมง**, และ **รายบัญชี 7d/30d/90d**
2. **บันทึก "Point-in-Time Feature Snapshot" (หัวใจของการเทรน AI ที่แม่นจริง)**
   - ทุกครั้งที่เกิด Alert + สุ่มเก็บ **1% ของธุรกรรมปกติแบบ Stratified** (แยกตามธนาคารและช่วงยอดเงิน) ให้บันทึก Feature Vector ~45 ตัว ณ วินาทีนั้นลงตาราง `core_feature_snapshots`
   - ตัวอย่าง Feature Vector 45 ตัว (Zero-PII 100%):
     - *Velocity:* `tx_cnt_1m`, `tx_cnt_5m`, `tx_cnt_1h`, `tx_cnt_24h`, `accel_ratio_1h_vs_21d`
     - *Amount:* `log_amt`, `amt_vs_sender_p50`, `amt_vs_sender_p95`, `amt_vs_corridor_p99`, `is_round_number`
     - *Flow / Mule:* `inflow_60m`, `outflow_60m`, `outflow_inflow_ratio_15m`, `outflow_inflow_ratio_60m`, `pass_through_median_sec`
     - *Network:* `distinct_recv_5m`, `distinct_senders_60m`, `distinct_src_banks_60m`, `new_recipient_flag`, `new_sender_ratio_60m`
     - *Temporal:* `hour_prob_sender` (ความน่าจะเป็นของชั่วโมงนั้นตามประวัติบัญชี), `days_since_last_seen`, `inter_arrival_cv`
     - *Context:* `is_p2p`, `is_foreign_ccy_new`, `recent_abuse_fails_5m`, `recent_inquiries_5m`, `inquiry_transfer_mismatch`
3. **เปิดใช้ `fraud-redis` (`:6379`) เป็น Shared Hot State**
   - ย้าย Sliding Window & Entity Risk State ที่สำคัญลง Redis เพื่อให้รัน `shadow-worker` ได้หลายตัวขนานกัน (High Availability) และรีสตาร์ทได้โดยไม่เสียหน้าต่างเวลา 60 นาที

---

### Phase 3: Unsupervised AI Anomaly Engine — เทรนได้ทันทีแม้ยังไม่มี Label โกง (สัปดาห์ที่ 3–4)
**เป้าหมาย:** ให้ Core จับ **รูปแบบการโกงแบบใหม่ (Zero-Day Fraud)** ที่ไม่ได้เขียนกฎไว้ล่วงหน้าได้ แม้ยังไม่มีฐานข้อมูลคดีโกงจำนวนมาก

1. **โมเดล AI ชุดที่ 1: Multi-Algorithm Unsupervised Ensemble**
   - **Isolation Forest** (จับจุดผิดปกติหลายมิติพร้อมกัน เช่น ยอดไม่ถึงเกณฑ์กฎ + เวลาไม่ดึกมาก + ผู้รับใหม่ + ความเร็วกลางๆ แต่รวมกันแล้วผิดปกติสุดขั้ว)
   - **Per-Corridor Robust Z-Score (Median + MAD)**: แยกมาตรฐานตามคู่ธนาคาร (เช่น โอน `MJB → FINA.LBB` 80M LAK ผิดปกติกว่า `BCEL → LDB` 80M LAK)
   - **Account Peer-Group Clustering (k-Means / HDBSCAN บน ClickHouse)**: จัดกลุ่มบัญชีตามพฤติกรรม (รายย่อย / ร้านค้าเล็ก / กิจการใหญ่ / กระเป๋าเงิน) แล้วเทียบธุรกรรมกับกลุ่มเพื่อน (Peer Group) — ช่วยแก้ปัญหาบัญชีใหม่ที่ยังไม่มีประวัติ 21 วัน!
2. **การ Deployment ความเร็วสูง (Sub-5ms, Zero-Python ใน Hot Path)**
   - เทรนใน Python (`scikit-learn` / `onnx`) ทุกคืนบน ClickHouse → แปลงเป็น **Pure-Go Scoring Artifact (JSON Tree / ONNX Runtime)** ที่มี SHA-256 คุมเวอร์ชัน
   - รันคู่ขนานในโหมด **Shadow AI Score (`ai_anomaly_score: 0–100`)** แสดงผลบนหน้ารายละเอียดธุรกรรมและ `#simulations` ก่อน โดยยังไม่รบกวนการแจ้งเตือนหลักจนกว่าจะผ่านเกณฑ์ Precision

---

### Phase 4: Dynamic Graph Intelligence & Mule-Ring Propagation (สัปดาห์ที่ 4–6)
**เป้าหมาย:** ปลดล็อกกฎเครือข่ายโกง **`R008` (Fraud connections), `R043` (Shared fraud recipients), `R045` (Links to multiple fraud networks), `C004`** และตรวจจับขบวนการฟอกเงินข้ามหลายธนาคาร

1. **Rolling 7-Day / 30-Day Money-Flow Graph (ClickHouse + Go Graph Worker)**
   - สร้าง Directed Weighted Graph ที่เก็บทั้งยอดเงิน, จำนวนครั้ง, เวลาห่างระหว่างขาเข้า-ขาออก (Temporal Edges)
2. **Personalized PageRank (PPR) / Risk Propagation**
   - เมื่อเจ้าหน้าที่หรือธนาคารสมาชิกยืนยัน **บัญชีม้า / บัญชีโกง (`CONFIRMED_FRAUD` หรือ `RESTRICTION`)** เพียง 1 บัญชี:
     - ระบบจะกระจายคะแนนความเสี่ยง (Decaying Risk Score) ย้อนขึ้นไปหา **บัญชีต้นน้ำที่โอนมา** (1–2 hop) และไล่ลงไปหา **บัญชีปลายน้ำที่รับเงินต่อไป** (1–2 hop) ภายในเวลาไม่กี่วินาที
     - บัญชีที่เชื่อมโยงกับบัญชีโกง ≥ 2 บัญชี หรือรับเงินต่อจากหลายเครือข่ายจะถูกติดธง **`R008 / R043 / R045 / C004`** ทันที!
3. **Coordinated Mule-Ring & Smurfing Detector**
   - ตรวจจับรูปแบบ **Fan-In → Bridge → Fan-Out** ข้าม 3+ ธนาคารภายใน 24 ชม. แม้แต่ละยอดจะถูกซอยให้ต่ำกว่าเกณฑ์กฎเดี่ยว (เช่น ซอยโอน 4.5M LAK × 10 ครั้งหลบเกณฑ์ 5M ของ `R036/R037`)

---

### Phase 5: Supervised ML (LightGBM) + Active Learning + SHAP ภาษาลาว (เดือนที่ 2–3)
**เป้าหมาย:** เมื่อมีข้อมูลย้อนกลับจากเจ้าหน้าที่และธนาคารสมาชิก (Labels) สะสมครบ **≥ 200–500 เคส** อัปเกรดเป็น **Supervised Fraud Classifier** ที่แม่นยำระดับธนาคารชั้นนำ

1. **Active Learning Loop (เปลี่ยนทุกการกดของเจ้าหน้าที่ให้เป็นการเทรน AI)**
   - ทุกครั้งที่ทีมงานกดบน Web Portal:
     - `#alerts` → `FALSE_POSITIVE` = **Label 0 (ปกติ)**
     - `#cases` → `Confirmed Fraud` / `#member-reports` = **Label 1 (ทุจริตจริง)**
     - `#labels` → ตรวจสอบยืนยัน (Verified) เพื่อแยกความน่าเชื่อถือของแหล่งที่มา (Weight สูงสุดให้ใบยืนยันจากธนาคารเจ้าของบัญชี)
   - **Uncertainty Sampling:** ส่งเคสที่ AI ลังเลที่สุด (คะแนน 45–65) ขึ้นมาเป็นคิวพิเศษวันละ 10–20 รายการให้เจ้าหน้าที่ช่วยตรวจ → ทำให้ AI เรียนรู้เร็วกว่าการสุ่มธรรมดา **5–10 เท่า**
2. **Time-Based Walk-Forward Training (LightGBM / CatBoost)**
   - แบ่งข้อมูลตามเวลาจริงเท่านั้น (เช่น Train สัปดาห์ 1–3 → Validate สัปดาห์ 4 → Out-of-Time Test สัปดาห์ 5) เพื่อวัดผลจริงแบบไม่โกงอนาคต
   - **Probability Calibration (Isotonic / Platt)** แปลงค่าทำนายเป็น **Unified Risk Score (`0–100`)** ที่มีความหมายเชิงสถิติจริง
3. **Explainable AI (SHAP → ภาษาลาวเข้าใจง่าย)**
   - แปลง Top-3 SHAP Feature Contributions เป็นประโยคภาษาลาวอัตโนมัติบนหน้าเว็บและ WhatsApp เช่น:
     > *"AI ປະເມີນຄວາມສ່ຽງ 94/100 ເນື່ອງຈາກ: (1) ຍອດໂອນສູງກວ່າປະຫວັດເດີມ 28 ເທົ່າ, (2) ໂອນໃນຊ່ວງເວລາທີ່ບັນຊີນີ້ບໍ່ເຄີຍໃຊ້ງານ (02:18), (3) ບັນຊີປາຍທາງເຊື່ອມໂຍງກັບກຸ່ມບັນຊີສ່ຽງ 2 ບັນຊີ"*
4. **Champion / Challenger Governance + Replay Simulator**
   - โมเดลใหม่ (Challenger) ต้องรันเงียบเทียบกับโมเดลหลัก (Champion) บนข้อมูลจริงอย่างน้อย 7 วัน
   - แสดงผลเปรียบเทียบบน `#simulations` และ **Grafana** (Precision@Top-50, Recall, Alert/Day ต่อธนาคาร, PSI Drift) → ผ่าน **Maker-Checker (`#approvals`)** ก่อนสลับใช้งานจริง พร้อมปุ่ม Rollback ภายใน 1 คลิก

---

### Phase 6: Automated Retraining, Drift Guard & Member Bank Intelligence Feeds (เดือนที่ 3+)
**เป้าหมาย:** ระบบฉลาดขึ้นเองอย่างยั่งยืน (Self-Healing ML Ops) และปลดล็อกกฎ 10 ข้อสุดท้าย (`58/58`)

1. **Automated Retraining & Drift Protection (Cron + Auto-Rollback)**
   - **รายวัน (03:00 น.):** รีเฟรช 21-day/30-day Behavioral Baseline + Smart Merchant Candidates
   - **รายสัปดาห์ (วันอาทิตย์ 04:00 น.):** เทรน Unsupervised + Supervised Challenger ใหม่ → รัน Backtest Replay อัตโนมัติ → เช็ก Safety Gate (ถ้า Alert Volume พุ่ง > 2x หรือ PSI > 0.25 → **ระงับการอัปเดตและแจ้งเตือน SRE ทันที**)
   - **Grafana (`:3001`) Live AI Observability:** แดชบอร์ดดู Real-time Precision, False-Positive Rate รายกฎ, Feature Drift (PSI), Latency p95/p99, และปริมาณ Alert รายธนาคาร
2. **Member Bank Intelligence Feed API (ปลดล็อก 10 กฎสุดท้าย)**
   - เปิดมาตรฐาน Webhook/Kafka Zero-PII ให้ธนาคารสมาชิกส่งสัญญาณเพิ่ม (แบบแฮชแล้ว ไม่ส่งข้อมูลส่วนบุคคล):
     - **`R049` (New Device Hash)** & **`R050` (Password/MFA Changed)** → ปลดล็อก **`C008`** (เปลี่ยนเครื่อง + เปลี่ยนรหัส + โอนยอดใหญ่ — ตัวจับ ATO ที่แม่นเกือบ 100%)
     - **`R011 / R012 / R013`** (รายงานโกง / เคสเปิด / ประวัติถูกระงับจากธนาคารสมาชิก)
     - **`R031 / R035`** (โอนข้ามประเทศครั้งแรก / ยอดใกล้เพดาน Tier บัญชี)

---

## 4. เกณฑ์วัดผลและ Safety Gates ก่อนปรับระดับความเข้มข้น

| ตัวชี้วัด (KPI) | เกณฑ์ผ่าน Shadow → Advisory | เกณฑ์ผ่าน Advisory → Soft-Challenge |
|---|---|---|
| **Alert Volume / วัน (ทั้ง 27 ธนาคาร)** | ≤ 50–100 alerts/day (ทีมวิเคราะห์ตรวจทัน) | ≤ 30 high-confidence alerts/day |
| **Precision (True Fraud / Alerts ที่ตรวจแล้ว)** | ≥ 35% (Rule + Unsupervised) | ≥ 75% (Hybrid Rule + LightGBM + Graph) |
| **False Positive Rate ต่อธนาคารใหญ่ (BCEL/LDB)** | ลดลง ≥ 50% หลัง Feedback Loop 30 วัน | < 5% บนกลุ่ม High-Risk Score ≥ 90 |
| **Scoring Latency (p99)** | < 20 ms (In-memory Go + Redis) | < 30 ms (รวม ONNX/LightGBM + Graph lookup) |
| **Auto-Rollback Guard** | ตัดกลับเวอร์ชันเดิมทันทีถ้า Alert > 2x ค่าเฉลี่ย 7 วัน | Fail-open เสมอ ห้ามทำให้การโอนของ LAPNet สะดุด |

---

## 5. แนะนำลำดับเริ่มทำทันที (Quick-Win สูงสุด)

> [!TIP]
> ทันทีที่การเทรนย้อนหลัง 21 วัน (`train-core-now.sh`) บน `app01` เสร็จในอีกไม่กี่นาทีนี้ แนะนำเริ่มจาก **Phase 1 + Phase 2A** ก่อน เพราะเห็นผลลัพธ์ความแม่นยำเร็วที่สุดใน 1–2 สัปดาห์โดยใช้ข้อมูลที่มีอยู่แล้วบน `app01` 100%:
> 1. **Behavioral Fingerprint v2 (24-Hour Clock + Quantiles p50/p95 + Smart Bot Entropy + Corridor Profile)** ใน Go Core
> 2. **Point-in-Time Feature Snapshot + ClickHouse Sync** เพื่อเริ่มสะสมชุดข้อมูล 45 features ตั้งแต่วันนี้ (ยิ่งเก็บเร็ว ยิ่งเทรน AI แม่นเร็ว)
> 3. **Unsupervised Anomaly Scorer (Isolation Forest + Peer-Group Z-Score)** รัน Shadow Score 0–100 คู่กับกฎ 41 ข้อ พร้อมคำอธิบายภาษาลาว
> 4. **เชื่อม Live `Inquiry` Stream** เพื่อปลุก `R016, R046, R047, R048` ให้ทำงานจริง 24/7
