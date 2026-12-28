import { randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { type EvidenceFamily, readShadowAlertDecisionEvidence } from "./shadow-alert-evidence";
import { readShadowAlertDecisionScore } from "./shadow-alert-score";
import {
  WaCaller,
  WaConfiguration,
  WaConnection,
  WaDestination,
  WaHttpError,
  WaProvider,
  WaSession,
  WaTestRun,
} from "./whatsapp";

/**
 * Real zero-mock WhatsApp Portal Service backed by a live WAHA (WhatsApp HTTP API) gateway.
 * - Zero hardcoded/fake connections, phone numbers, groups, or placeholder QR codes.
 * - Returns real scannable WhatsApp Web QR PNGs from WAHA, real linked WhatsApp groups,
 *   real disconnect/logout, and sends real test messages via WAHA `/api/sendText`.
 * - Enforces all PC08 invariants: CSRF, scope checks, atomic revision 409, masked phone only,
 *   and pausing automation whenever destinations change or account disconnects.
 */

type LiveConfigState = {
  bankByConnection: Record<string, string>;
  scopeByConnection: Record<string, "ALL" | string>;
  configurations: Record<string, WaConfiguration>;
  testRuns: Record<string, WaTestRun & { bankId: string }>;
  enabledSinceByConnection: Record<string, string>;
  dispatchedAlerts: Record<string, string>;
};

export type WaRuleCatalogInfo = {
  id: string;
  name: string;
  summary: string;
};

export type WaShadowAlertItem = {
  id: string;
  created_at?: string;
  observed_at?: string;
  event_id?: number | string;
  source_id?: number | string;
  source_txtime?: string;
  from_member?: string;
  to_member?: string;
  currency?: string;
  amount_minor?: number;
  // Legacy persisted shadow-alert marker.
  score?: number;
  alert_action?: string;
  entity_hash_prefix12?: string;
  matched_rules?: string[];
  reason_codes?: string[];
  state?: string;
};

type LiveQrSession = {
  id: string;
  providerId: string;
  wahaSession: string;
  bankId: string;
  actorSubject: string;
  expiresAt: string;
  cancelled: boolean;
  wasConnectedBefore: boolean;
};

const PROVIDER: WaProvider = {
  id: "waha-live",
  name: "WhatsApp Web Gateway",
  capabilities: {
    qrLogin: true,
    groups: true,
    automaticMessages: true,
    testMessages: true,
  },
};

const DEFAULT_WAHA_SESSION = "default";

const LAO_EVIDENCE_FAMILIES: Record<EvidenceFamily, string> = {
  VELOCITY: "ຄວາມຖີ່ທຸລະກຳ",
  AMOUNT: "ຈຳນວນເງິນ",
  RECIPIENT_PATTERN: "ຮູບແບບຜູ້ຮັບ",
  FLOW: "ການໄຫຼຂອງເງິນ",
  TIMING: "ຈັງຫວະເວລາ",
  HISTORY_BASELINE: "ພຶດຕິກຳໃນອະດີດ",
  TRANSFER_GRAPH: "ເຄືອຂ່າຍການໂອນ",
  EXTERNAL_INTELLIGENCE: "ຂໍ້ມູນພາຍນອກ",
  DEVICE_AUTH: "ອຸປະກອນ ແລະ ການຢືນຢັນ",
  INQUIRY_ACTIVITY: "ການສອບຖາມ",
  IDENTITY_INTEGRITY: "ຄວາມຖືກຕ້ອງຂອງຕົວຕົນ",
  UNKNOWN: "ບໍ່ລະບຸກຸ່ມ",
};

const LAO_PLAIN_RULE_EXPLANATIONS: Record<string, { title: string; why: string }> = {
  R001: { title: "ບັນຊີປາຍທາງຢູ່ໃນບັນຊີຈຳກັດສິດ/ບັນຊີດຳ", why: "ບັນຊີຜູ້ຮັບກົງກັບລາຍການຈຳກັດສິດ (Restriction List) ທີ່ຜູ້ດູແລລະບົບອະນຸມັດໄວ້ໃນ Web Portal" },
  R002: { title: "ໂອນເງິນຖີ່ຜິດປົກກະຕິພາຍໃນ 1 ນາທີ", why: "ຜູ້ໂອນສັ່ງໂອນ 8–15 ຄັ້ງຂຶ້ນໄປພາຍໃນ 1 ນາທີ (ອາດເປັນບັອດ ຫຼື ບັນຊີຖືກສວມຮອຍ)" },
  R003: { title: "ໂອນເງິນກ້ອນໃຫຍ່ໄປຫາບັນຊີປາຍທາງໃໝ່", why: "ໂອນມູນຄ່າສູງໄປຫາຜູ້ຮັບໃໝ່ທີ່ບໍ່ເຄີຍໂອນຫາມາກ່ອນໃນຮອບ 21 ມື້" },
  R004: { title: "ບັນຊີປາຍທາງຮັບເງິນໂອນ P2P ຈາກຫຼາຍຄົນຜິດປົກກະຕິ (60 ນາທີ)", why: "ມີຜູ້ໂອນ P2P 15 ບັນຊີຂຶ້ນໄປ ໂອນເຂົ້າບັນຊີດຽວກັນໃນ 60 ນາທີ (ເຂົ້າຂ່າຍບັນຊີມ້າຮັບລວມເງິນ)" },
  R005: { title: "ຍອດເງິນໂອນສູງຜິດປົກກະຕິທຽບກັບປະຫວັດເດີມ", why: "ຍອດໂອນສູງກວ່າປົກກະຕິ 20 ເທົ່າຂຶ້ນໄປ ແລະ ຕັ້ງແຕ່ 100 ລ້ານກີບຂຶ້ນໄປ" },
  R006: { title: "ເງິນເຂົ້າແລ້ວຖືກໂອນອອກທັນທີພາຍໃນ 15 ນາທີ", why: "ຮັບເງິນ 100 ລ້ານກີບຂຶ້ນໄປ ແລ້ວໂອນອອກຕໍ່ທັນທີ 85%+ ໃນ 15 ນາທີ (ບັນຊີມ້າທາງຜ່ານ)" },
  R007: { title: "ຈຳນວນຄັ້ງການໂອນພຸ່ງສູງຜິດປົກກະຕິທຽບກັບປະຫວັດ", why: "ໂອນ 20 ຄັ້ງຂຶ້ນໄປໃນ 60 ນາທີ ສູງກວ່າຄ່າສະເລ່ຍປົກກະຕິ 15 ເທົ່າຂຶ້ນໄປ" },
  R008: { title: "ບັນຊີມີຄວາມເຊື່ອມໂຍງກັບກຸ່ມບັນຊີສ່ຽງ", why: "ບັນຊີນີ້ເຄີຍມີການໂອນ ຫຼື ຮັບເງິນໂດຍກົງກັບບັນຊີທີ່ຢູ່ໃນລາຍການເຝົ້າລະວັງ ຫຼື ຈຳກັດສິດ" },
  R009: { title: "ບັນຊີຜູ້ໂອນຢູ່ໃນບັນຊີຈຳກັດສິດ/ບັນຊີດຳ", why: "ບັນຊີຜູ້ໂອນກົງກັບລາຍການຈຳກັດສິດ (Restriction List) ທີ່ຜູ້ດູແລລະບົບອະນຸມັດໄວ້ໃນ Web Portal" },
  R010: { title: "ບັນຊີກ່ຽວຂ້ອງຢູ່ໃນລາຍຊື່ເຝົ້າລະວັງ (Watchlist)", why: "ບັນຊີຜູ້ໂອນ ຫຼື ຜູ້ຮັບຢູ່ໃນ Watchlist ຂອງລະບົບ ແລະ ພົບສັນຍານຜິດປົກກະຕິຮ່ວມນຳ" },
  R011: { title: "ບັນຊີຖືກລາຍງານທຸຈະລິດຫຼາຍຄັ້ງຈາກທະນາຄານສະມາຊິກ", why: "ມີການລາຍງານທຸຈະລິດຕໍ່ບັນຊີນີ້ຕັ້ງແຕ່ 2 ຄັ້ງຂຶ້ນໄປຈາກທະນາຄານສະມາຊິກ" },
  R012: { title: "ບັນຊີກຳລັງມີກໍລະນີສືບສວນທຸຈະລິດເປີດຢູ່", why: "ທະນາຄານສະມາຊິກແຈ້ງວ່າບັນຊີນີ້ຢູ່ລະຫວ່າງການສືບສວນທຸຈະລິດ" },
  R013: { title: "ບັນຊີເຄີຍມີປະຫວັດຖືກລະງັບມາກ່ອນ", why: "ທະນາຄານສະມາຊິກແຈ້ງວ່າບັນຊີນີ້ເຄີຍຖືກລະງັບການໃຊ້ງານມາກ່ອນ" },
  R014: { title: "ໂອນເງິນລົວຕໍ່ເນື່ອງພາຍໃນ 5 ນາທີ", why: "ຜູ້ໂອນທຳລາຍການໂອນຕໍ່ເນື່ອງ 20 ຄັ້ງຂຶ້ນໄປພາຍໃນ 5 ນາທີ" },
  R015: { title: "ໂອນເງິນກະຈາຍໄປຫາຜູ້ຮັບຫຼາຍບັນຊີພາຍໃນ 5 ນາທີ", why: "ໂອນກະຈາຍໄປຫາຜູ້ຮັບ 5 ບັນຊີ P2P (ຫຼື 15 ບັນຊີທັງໝົດ) ພາຍໃນ 5 ນາທີ" },
  R016: { title: "ກວດສອບເລກບັນຊີ (Inquiry) ຖີ່ຜິດປົກກະຕິໃນ 5 ນາທີ", why: "ຍິງກວດສອບບັນຊີປາຍທາງ 120–300 ຄັ້ງຂຶ້ນໄປໃນ 5 ນາທີ" },
  R017: { title: "ບັນຊີຖືກອາຍັດຕາມກົດໝາຍ ຫຼື ທຳລາຍການຜິດພາດຊ້ຳໆ", why: "ບັນຊີຖືກລະງັບຕາມກົດໝາຍ ຫຼື ຖືກປະຕິເສດທຸລະກຳຊ້ຳກັນຫຼາຍຄັ້ງໃນ 5 ນາທີ" },
  R018: { title: "ຈັງຫວະການໂອນຄົງທີ່ຄືໂປຣແກຣມອັດຕະໂນມັດ (Bot)", why: "ໂອນຕໍ່ເນື່ອງ 10 ຄັ້ງຂຶ້ນໄປໃນ 10 ນາທີ ໄລຍະຫ່າງເທົ່າກັນຜິດມະນຸດ" },
  R019: { title: "ຍອດໂອນລວມສະສົມສູງຫຼາຍພາຍໃນ 5 ນາທີ", why: "ຍອດໂອນອອກລວມສູງເຖິງ 2,000 ລ້ານກີບຂຶ້ນໄປພາຍໃນ 5 ນາທີ" },
  R020: { title: "ສົ່ງຄຳສັ່ງໂອນເງິນຊ້ອນກັນຫຼາຍລາຍການພ້ອມກັນ", why: "ສົ່ງຄຳສັ່ງໂອນຊ້ອນກັນ 3 ລາຍການຂຶ້ນໄປພ້ອມກັນ" },
  R021: { title: "ຮັບເງິນເຂົ້າແລ້ວໂອນອອກເກືອບໝົດພາຍໃນ 60 ນາທີ", why: "ຮັບເງິນລວມ 100 ລ້ານກີບຂຶ້ນໄປ ແລ້ວໂອນອອກຕໍ່ 85%+ ໃນ 60 ນາທີ" },
  R022: { title: "ຮັບເງິນໂອນ P2P ຈາກ 3 ທະນາຄານຂຶ້ນໄປ (60 ນາທີ)", why: "ບັນຊີປາຍທາງຮັບເງິນ P2P ຈາກ 3 ທະນາຄານຂຶ້ນໄປໃນ 60 ນາທີ (ບັນຊີມ້າຮັບເງິນຂ້າມທະນາຄານ)" },
  R023: { title: "ລວມເງິນຈາກຫຼາຍຜູ້ໂອນແລ້ວໂອນອອກກ້ອນໃຫຍ່", why: "ຮັບຈາກ 5 ຜູ້ໂອນຂຶ້ນໄປໃນ 60 ນາທີ ແລ້ວໂອນອອກກ້ອນດຽວ 50 ລ້ານກີບຂຶ້ນໄປ" },
  R024: { title: "ຮັບເງິນກ້ອນໃຫຍ່ແລ້ວແຕກຍ່ອຍກະຈາຍຫຼາຍບັນຊີ", why: "ຮັບ 50 ລ້ານກີບຂຶ້ນໄປ ແລ້ວແຍກໂອນ 80%+ ໃຫ້ 5 ບັນຊີຂຶ້ນໄປໃນ 60 ນາທີ" },
  R025: { title: "ຜູ້ໂອນໜ້າໃໝ່ຫຼາຍຄົນໂອນເຂົ້າບັນຊີດຽວພ້ອມກັນ", why: "ຮັບຈາກ 8 ຜູ້ໂອນຂຶ້ນໄປໃນ 60 ນາທີ ໂດຍ 80%+ ເປັນຜູ້ໂອນໃໝ່" },
  R026: { title: "ໝຸນເງິນເຂົ້າ-ອອກຊ້ຳໆຫຼາຍຮອບໃນ 24 ຊົ່ວໂມງ", why: "ຮັບເງິນແລ້ວໂອນອອກທັນທີຊ້ຳກັນ 3 ຮອບຂຶ້ນໄປໃນ 24 ຊົ່ວໂມງ" },
  R027: { title: "ບັນຊີງຽບດົນກັບມາເຄື່ອນໄຫວດ້ວຍເງິນກ້ອນໃຫຍ່", why: "ບໍ່ເຄື່ອນໄຫວ 14 ມື້ຂຶ້ນໄປ ກັບມາໂອນ/ຮັບທັນທີ 50 ລ້ານກີບຂຶ້ນໄປ" },
  R028: { title: "ຍອດເງິນໂອນເຂົ້າພຸ່ງສູງຜິດປົກກະຕິ", why: "ຮັບເງິນ 100 ລ້ານກີບຂຶ້ນໄປໃນ 60 ນາທີ ສູງກວ່າປົກກະຕິ 20 ເທົ່າຂຶ້ນໄປ" },
  R029: { title: "ໂອນເງິນມູນຄ່າສູງໃນຊ່ວງເດິກ (00:00–05:00)", why: "ໂອນເງິນກ້ອນໃຫຍ່ໃນຊ່ວງເວລາສ່ຽງ 00:00–05:00 ໂມງເຊົ້າ" },
  R031: { title: "ໂອນເງິນຂ້າມປະເທດຄັ້ງທຳອິດດ້ວຍຍອດສູງ", why: "ບັນຊີທຳລາຍການໂອນຂ້າມປະເທດຄັ້ງທຳອິດດ້ວຍມູນຄ່າສູງ" },
  R032: { title: "ປ່ຽນໄປໂອນສະກຸນເງິນຕ່າງປະເທດມູນຄ່າສູງກະທັນຫັນ", why: "ບັນຊີທີ່ເຄີຍໃຊ້ສະກຸນເງິນດຽວ ປ່ຽນມາໂອນ THB/USD/CNY ມູນຄ່າສູງ" },
  R033: { title: "ໂອນຫາຜູ້ຮັບໜ້າໃໝ່ 10 ບັນຊີຂຶ້ນໄປໃນ 60 ນາທີ", why: "ໂອນໄປຫາບັນຊີບຸກຄົນໃໝ່ 10 ບັນຊີຂຶ້ນໄປພາຍໃນ 60 ນາທີ" },
  R034: { title: "ບັນຊີຮັບເງິນຢ່າງດຽວ ປ່ຽນມາໂອນເງິນກ້ອນໃຫຍ່ອອກ", why: "ບັນຊີທີ່ເຄີຍແຕ່ຮັບເງິນ ປ່ຽນມາສັ່ງໂອນອອກ 50 ລ້ານກີບຂຶ້ນໄປ" },
  R035: { title: "ຍອດໂອນໃກ້ເພດານສູງສຸດຂອງລະດັບບັນຊີ", why: "ຍອດໂອນສູງໃກ້ຂີດຈຳກັດປະຈຳວັນຂອງປະເພດບັນຊີ" },
  R036: { title: "ໂອນຍອດເງິນເທົ່າກັນຊ້ຳໆຫຼາຍຄັ້ງໃນ 10 ນາທີ", why: "ໂອນຍອດເທົ່າກັນເປະ 4 ຄັ້ງຂຶ້ນໄປ (5 ລ້ານກີບ+) ໃນ 10 ນາທີ" },
  R037: { title: "ຫຼາຍບັນຊີໂອນຍອດໃກ້ຄຽງກັນເຂົ້າຜູ້ຮັບດຽວ", why: "ຜູ້ໂອນ 5 ບັນຊີຂຶ້ນໄປ ໂອນຍອດໃກ້ຄຽງກັນເຂົ້າບັນຊີດຽວໃນ 60 ນາທີ" },
  R038: { title: "ໂອນຍອດນ້ອຍລອງບັນຊີ ກ່ອນໂອນກ້ອນໃຫຍ່ຕາມທັນທີ", why: "ໂອນລອງບໍ່ເກີນ 20,000 ກີບ ແລ້ວໂອນ 100 ລ້ານກີບຂຶ້ນໄປຕາມໃນ 30 ນາທີ" },
  R039: { title: "ແຍກໂອນເງິນກ້ອນໃຫຍ່ກະຈາຍໄປ 3 ທະນາຄານຂຶ້ນໄປ", why: "ແຍກໂອນລວມ 100 ລ້ານກີບຂຶ້ນໄປ ໄປຫາ 3 ທະນາຄານໃນ 15 ນາທີ" },
  R040: { title: "ແຍກໂອນກະຈາຍຫຼາຍທະນາຄານຊ້ຳກັນຫຼາຍມື້", why: "ແຍກໂອນຫຼາຍທະນາຄານຊ້ຳກັນ 3 ມື້ຂຶ້ນໄປໃນຮອບ 7 ມື້" },
  R041: { title: "ໂອນເງິນໝຸນວົນກັບຄືນຫາບັນຊີຕົ້ນທາງ", why: "ເງິນໂອນຕໍ່ກັນ 2–3 ທອດ ແລ້ວວົນກັບບັນຊີຕົ້ນທາງໃນ 4 ຊົ່ວໂມງ" },
  R042: { title: "ໂອນເງິນຕໍ່ກັນເປັນທອດໆ 3 ບັນຊີຂຶ້ນໄປ", why: "ເງິນຖືກສົ່ງຕໍ່ກັນ 3 ທອດຂຶ້ນໄປໃນ 2 ຊົ່ວໂມງ ເພື່ອປິດບັງເສັ້ນທາງ" },
  R043: { title: "ບັນຊີປາຍທາງຮັບເງິນຮ່ວມຈາກຫຼາຍບັນຊີສ່ຽງ", why: "ບັນຊີຜູ້ຮັບນີ້ໄດ້ຮັບເງິນໂອນຈາກບັນຊີສ່ຽງ ຫຼື ບັນຊີຈຳກັດສິດຕັ້ງແຕ່ 2 ບັນຊີຂຶ້ນໄປ" },
  R044: { title: "ກຸ່ມບັນຊີໂອນເງິນໝຸນວຽນກັນເອງເປັນວົງປິດ", why: "ກຸ່ມ 4 ບັນຊີຂຶ້ນໄປ ໂອນໝຸນວຽນກັນເອງ ລວມ 50 ລ້ານກີບຂຶ້ນໄປ" },
  R045: { title: "ບັນຊີເຊື່ອມໂຍງກັບຫຼາຍກຸ່ມບັນຊີສ່ຽງ", why: "ບັນຊີນີ້ມີການເຄື່ອນໄຫວເຊື່ອມໂຍງກັບກຸ່ມບັນຊີສ່ຽງຕັ້ງແຕ່ 2 ກຸ່ມຂຶ້ນໄປ" },
  R046: { title: "ຍິງກວດສອບຊື່ບັນຊີຫຼາຍບັນຊີຜິດປົກກະຕິໃນ 5 ນາທີ", why: "ກວດສອບເລກບັນຊີຕ່າງກັນ 20–150 ບັນຊີຂຶ້ນໄປໃນ 5 ນາທີ" },
  R047: { title: "ບັນຊີຜູ້ຮັບຕອນໂອນຈິງບໍ່ກົງກັບຕອນກວດສອບຊື່", why: "ເລກອ້າງອີງດຽວກັນ ແຕ່ບັນຊີປາຍທາງຕອນໂອນຈິງບໍ່ກົງກັບຕອນ Inquiry" },
  R048: { title: "ກວດສອບບັນຊີຜິດພາດຊ້ຳໆ (ສຸ່ມເດົາເລກບັນຊີ)", why: "ເກີດຂໍ້ຜິດພາດບັນຊີບໍ່ຖືກຕ້ອງຊ້ຳໆໃນ 5 ນາທີ" },
  R049: { title: "ທຳລາຍການຈາກອຸປະກອນໃໝ່ທີ່ບໍ່ເຄີຍໃຊ້ງານ", why: "ທະນາຄານຕົ້ນທາງແຈ້ງວ່າບັນຊີນີ້ເຂົ້າລະບົບຈາກອຸປະກອນໃໝ່" },
  R050: { title: "ມີການປ່ຽນລະຫັດຜ່ານ/MFA ກ່ອນໂອນເງິນ", why: "ທະນາຄານຕົ້ນທາງແຈ້ງວ່າບັນຊີຫາກໍ່ປ່ຽນລະຫັດຜ່ານ ຫຼື ຕັ້ງຄ່າຢືນຢັນຕົວຕົນ" },
  C001: { title: "ບັນຊີມ້າຮັບລວມເງິນຈາກຫຼາຍທະນາຄານແລ້ວໂອນອອກທັນທີ", why: "ຮັບເງິນ P2P ຈາກຫຼາຍຄົນ/ຫຼາຍທະນາຄານ ແລ້ວໂອນອອກ 85%+ ຢ່າງໄວວາ" },
  C002: { title: "ບັນຊີຖືກສວມຮອຍຍາມເດິກ (ຍອດພຸ່ງສູງ + ຜູ້ຮັບໃໝ່)", why: "ໂອນສູງກວ່າປົກກະຕິ 20 ເທົ່າ+ ຊ່ວງ 00:00–05:00 ຫາບັນຊີຜູ້ຮັບໃໝ່" },
  C003: { title: "ໂອນລອງຍອດນ້ອຍແລ້ວໂອນກ້ອນໃຫຍ່ ກ່ຽວຂ້ອງກັບບັນຊີເຝົ້າລະວັງ", why: "ໂອນລອງຍອດນ້ອຍແລ້ວໂອນ 100 ລ້ານກີບ+ ຕາມທັນທີ ໂດຍກ່ຽວຂ້ອງກັບບັນຊີໃນ Watchlist" },
  C004: { title: "ລວມເງິນຢ່າງໄວວາແລ້ວໂອນຕໍ່ໃຫ້ບັນຊີໃນກຸ່ມສ່ຽງ", why: "ລວມເງິນຈາກຫຼາຍຜູ້ໂອນແລ້ວໂອນຕໍ່ເຂົ້າບັນຊີທີ່ມີຄວາມເຊື່ອມໂຍງກັບກຸ່ມສ່ຽງ" },
  C005: { title: "ໂອນກະຈາຍເງິນຄວາມໄວສູງໄປຫຼາຍບັນຊີຜິດປົກກະຕິ", why: "ໂອນລົວແລະກະຈາຍເງິນໄປຫຼາຍຜູ້ຮັບ/ຫຼາຍທະນາຄານພາຍໃນບໍ່ເທົ່າໃດນາທີ" },
  C006: { title: "ໂອນເງິນຍອດເທົ່າໆກັນວົນເປັນວົງກົມໃນ 60 ນາທີ", why: "ໂອນຍອດໃກ້ຄຽງກັນວົນກັບຄືນບັນຊີເດີມພາຍໃນ 60 ນາທີ" },
  C007: { title: "ບັນຊີງຽບດົນຮັບເງິນກ້ອນໃຫຍ່ແລ້ວແຕກຍ່ອຍກະຈາຍຕໍ່ທັນທີ", why: "ບັນຊີບໍ່ເຄື່ອນໄຫວດົນ ກັບມາຮັບເງິນພຸ່ງສູງແລ້ວແຍກໂອນອອກຫຼາຍບັນຊີທັນທີ" },
  C008: { title: "ປ່ຽນອຸປະກອນໃໝ່ + ປ່ຽນລະຫັດຜ່ານ ແລ້ວໂອນຍອດໃຫຍ່ທັນທີ", why: "ສັນຍານບັນຊີຖືກສວມຮອຍລະດັບສູງ: ປ່ຽນອຸປະກອນໃໝ່ພ້ອມປ່ຽນລະຫັດ/MFA ແລ້ວໂອນເງິນກ້ອນໃຫຍ່ທັນທີ" },
  A001: { title: "ພຶດຕິກຳການໂອນຜິດປົກກະຕິທຽບກັບປະຫວັດບັນຊີ", why: "ຍອດໂອນສູງກວ່າປະຫວັດການໃຊ້ງານເດີມຫຼາຍເທົ່າ ພ້ອມໂອນໄປທະນາຄານ/ຜູ້ຮັບໃໝ່ ຫຼື ນອກຊ່ວງເວລາໃຊ້ງານປົກກະຕິ" },
  A002: { title: "ຮູບແບບທຸລະກຳຜິດປົກກະຕິລະດັບສູງ", why: "ທຸລະກຳນີ້ມີລັກສະນະຜິດແຜກຈາກຮູບແບບການໂອນປົກກະຕິໃນເສັ້ນທາງທະນາຄານນີ້ຢ່າງຊັດເຈນ" },
  A003: { title: "ບັນຊີໃໝ່ໂອນຍອດສູງຜິດປົກກະຕິໃນເສັ້ນທາງນີ້", why: "ບັນຊີທີ່ຍັງບໍ່ມີປະຫວັດເດີມ ສັ່ງໂອນຍອດສູງເກີນຄ່າປົກກະຕິຂອງເສັ້ນທາງທະນາຄານນີ້ຫຼາຍເທົ່າ" },
  A004: { title: "ຊອຍຍອດໂອນຫຼົບເພດານ ຫຼື ຜ່ານເງິນໄວຂ້າມທະນາຄານ", why: "ຊອຍໂອນຍອດຕ່ຳກວ່າເພດານຫຼາຍຄັ້ງຕິດຕໍ່ກັນ ຫຼື ຮັບຈາກຫຼາຍທະນາຄານແລ້ວໂອນອອກທັນທີພາຍໃນ 10 ນາທີ" },
  A005: { title: "ສັນຍານຄວາມສ່ຽງສູງຫຼາຍມິຕິພ້ອມກັນ", why: "ພົບສັນຍານຜິດປົກກະຕິສອດຄ່ອງກັນຫຼາຍດ້ານພ້ອມກັນທັງພຶດຕິກຳ, ຍອດເງິນ ແລະ ເສັ້ນທາງທະນາຄານ" },
  A006: { title: "ລາຍການຍົກເລີກ/ຕີກັບຖີ່ຜິດປົກກະຕິ", why: "ເກີດລາຍການຍົກເລີກ/ຕີກັບຍອດໃຫຍ່ຫຼາຍຄັ້ງພາຍໃນ 30 ນາທີ (ໂດຍທະນາຄານປາຍທາງບໍ່ໄດ້ຂັດຂ້ອງ)" },
  A007: { title: "ຫຼາຍບັນຊີຫຼາຍທະນາຄານໂອນເຂົ້າພ້ອມກັນໃນ 3 ນາທີ", why: "ຜູ້ໂອນຫຼາຍຄົນຈາກຫຼາຍທະນາຄານໂອນກ້ອນໃຫຍ່ເຂົ້າບັນຊີດຽວກັນພ້ອມໆກັນພາຍໃນ 3 ນາທີ" },
  A008: { title: "ຖອນໂອນເງິນອອກໄວຫຼາຍຜູ້ຮັບໃນ 15 ນາທີ", why: "ຍອດໂອນອອກລວມໃນ 15 ນາທີສູງກວ່າປະຫວັດເດີມຫຼາຍເທົ່າ ແລະ ກະຈາຍໄປຫຼາຍຜູ້ຮັບພ້ອມກັນ" },
};

const LAO_ML_DRIVER_LABELS: Record<string, string> = {
  ML_DRIVER_LOGAMOUNTLAK: "ຈຳນວນເງິນໂອນສູງຜິດປົກກະຕິ",
  ML_DRIVER_ISNIGHTHOUR: "ທຳລາຍການໃນຊ່ວງເວລາເດິກ",
  ML_DRIVER_TXCNT60S: "ຄວາມຖີ່ການໂອນໃນ 1 ນາທີສູງ",
  ML_DRIVER_TXCNT300S: "ຄວາມຖີ່ການໂອນໃນ 5 ນາທີສູງ",
  ML_DRIVER_TXCNT3600S: "ຄວາມຖີ່ການໂອນໃນ 60 ນາທີສູງ",
  ML_DRIVER_LOGAMTSUM300S: "ຍອດສະສົມ 5 ນາທີສູງຜິດປົກກະຕິ",
  ML_DRIVER_DISTINCTRECV5M: "ໂອນກະຈາຍຫາຫຼາຍຜູ້ຮັບໃນ 5 ນາທີ",
  ML_DRIVER_DISTINCTSEND60M: "ຮັບເງິນຈາກຫຼາຍຜູ້ໂອນໃນ 60 ນາທີ",
  ML_DRIVER_DISTINCTBANKS60M: "ກ່ຽວຂ້ອງກັບຫຼາຍທະນາຄານໃນ 60 ນາທີ",
  ML_DRIVER_LOGINFLOW60M: "ຍອດເງິນເຂົ້າ 60 ນາທີສູງຜິດປົກກະຕິ",
  ML_DRIVER_LOGOUTFLOW60M: "ຍອດໂອນອອກ 60 ນາທີສູງຜິດປົກກະຕິ",
  ML_DRIVER_OUTFLOWRATIO60M: "ອັດຕາໂອນອອກຕໍ່ເງິນເຂົ້າສູງຫຼາຍ",
  ML_DRIVER_ABUSEFAILS5M: "ມີຂໍ້ຜິດພາດດ້ານຄວາມປອດໄພຊ້ຳໆ",
  ML_DRIVER_LOGAMTVSP50: "ຍອດໂອນສູງກວ່າປະຫວັດປົກກະຕິຂອງບັນຊີ",
  ML_DRIVER_LOGAMTVSP95: "ຍອດໂອນສູງເກີນປະຫວັດການໃຊ້ງານເດີມ",
  ML_DRIVER_NOVELTYINDEX: "ຜູ້ຮັບໃໝ່/ທະນາຄານໃໝ່ ຫຼື ນອກເວລາປົກກະຕິ",
  ML_CORRIDOR_AMOUNT_Z_EXTREME: "ຍອດເງິນສູງຜິດປົກກະຕິສຳລັບເສັ້ນທາງທະນາຄານນີ້",
};

function formatLaoDateTime(raw: string): string {
  const clean = raw.replace("T", " ").replace(/\.\d+Z?$/, "").replace(/Z$/, "").trim();
  const m = clean.match(/^(\d{4})-(\d{2})-(\d{2})\s+(\d{2}:\d{2}:\d{2})$/);
  if (m) return `${m[3]}/${m[2]}/${m[1]} ${m[4]} (ICT)`;
  return `${clean} (ICT)`;
}

function fmtLak(n: number): string {
  return `${Math.round(n).toLocaleString("en-US")} ກີບ`;
}

function parseAlertFacts(reasons: string[]): Record<string, string> {
  const facts: Record<string, string> = {};
  for (const rc of reasons) {
    if (!rc.startsWith("FACT:")) continue;
    const eq = rc.indexOf("=");
    if (eq > 5) facts[rc.slice(5, eq)] = rc.slice(eq + 1);
  }
  return facts;
}

function fmtBankList(raw?: string): string {
  if (!raw) return "";
  return raw.split(",").map((s) => s.trim()).filter(Boolean).join(", ");
}

function fmtLaoDurationSec(totalSec: number): string {
  const s = Math.max(0, Math.round(totalSec));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = s % 60;
  const parts: string[] = [];
  if (h > 0) parts.push(`${h} ຊົ່ວໂມງ`);
  if (m > 0) parts.push(`${m} ນາທີ`);
  if (sec > 0 || parts.length === 0) parts.push(`${sec} ວິນາທີ`);
  return parts.join(" ");
}

type ForensicRoundItem = {
  roundNo: number;
  clock: string;
  gapSec: number;
  from: string;
  to: string;
  lak: number;
};

function parseForensicRounds(raw?: string): ForensicRoundItem[] {
  if (!raw) return [];
  const out: ForensicRoundItem[] = [];
  for (const tok of raw.split("|")) {
    const m = tok.match(/^\s*(\d+)@(\d{2}:\d{2}:\d{2})\+(\d+)s>(.+?)->(.+?):(-?\d+)\s*$/);
    if (!m) continue;
    out.push({
      roundNo: Number(m[1]),
      clock: m[2],
      gapSec: Number(m[3]),
      from: m[4].trim(),
      to: m[5].trim(),
      lak: Number(m[6]),
    });
  }
  return out;
}

const RECEIVER_CENTRIC_RULES = new Set([
  "R001",
  "R004",
  "R022",
  "R025",
  "R028",
  "R037",
  "R043",
  "A007",
]);

const LAO_BANK_REVIEW_GUIDANCE: Record<string, string> = {
  R001: "ບັນຊີຜູ້ຮັບຢູ່ໃນລາຍຊື່ຈຳກັດສິດ — ກະລຸນາກວດສອບກໍລະນີອ້າງອີງ ແລະ ພິຈາລະນາລະງັບ/ຕິດຕາມປາຍທາງທັນທີ",
  R002: "ໂອນຖີ່ຜິດປົກກະຕິໃນໄລຍະສັ້ນ — ກະລຸນາກວດສອບ Device/IP/Session ຂອງຜູ້ໂອນວ່າຖືກສວມຮອຍ ຫຼື ໃຊ້ຄຳສັ່ງໂອນອັດຕະໂນມັດ",
  R003: "ໂອນຍອດສູງຫາຜູ້ຮັບໃໝ່ຄັ້ງທຳອິດ — ຄວນຢືນຢັນເຈດຕະນາຂອງລູກຄ້າຕົ້ນທາງ ເພື່ອປ້ອງກັນການຖືກຫຼອກໂອນເງິນ",
  R004: "ບັນຊີປາຍທາງຮັບເງິນຈາກຫຼາຍຜູ້ໂອນຜິດປົກກະຕິ — ກະລຸນາກວດສອບວ່າເປັນຮ້ານຄ້າທີ່ຈົດທະບຽນຖືກຕ້ອງ ຫຼື ບັນຊີມ້າຮັບລວມເງິນ",
  R005: "ຍອດໂອນສູງເກີນພຶດຕິກຳປົກກະຕິຫຼາຍເທົ່າ — ກະລຸນາກວດສອບຂໍ້ມູນ KYC, ແຫຼ່ງລາຍຮັບ ແລະ ຄວາມສຳພັນກັບບັນຊີປາຍທາງ",
  R006: "ເງິນເຂົ້າແລ້ວຖືກໂອນອອກຕໍ່ທັນທີ — ພຶດຕິກຳຄ້າຍບັນຊີມ້າທາງຜ່ານ ຄວນກວດສອບຕົ້ນທາງເງິນເຂົ້າ ແລະ ປາຍທາງທີ່ຮັບເງິນຕໍ່",
  R007: "ຄວາມຖີ່ການໂອນພຸ່ງສູງກວ່າປະຫວັດເດີມຫຼາຍ — ກະລຸນາກວດສອບວ່າມີການສວມຮອຍບັນຊີ ຫຼື ແຍກຍ່ອຍໂອນເງິນອອກ",
  R008: "ບັນຊີມີເສັ້ນທາງເງິນເຊື່ອມໂຍງກັບກຸ່ມບັນຊີສ່ຽງ — ຄວນກວດສອບຄວາມກ່ຽວພັນກັບກໍລະນີທຸຈະລິດກ່ອນໜ້າ",
  R009: "ບັນຊີຜູ້ໂອນຢູ່ໃນລາຍຊື່ຈຳກັດສິດ — ກະລຸນາກວດສອບສະຖານະບັນຊີຕົ້ນທາງ ແລະ ກໍລະນີສືບສວນທີ່ກ່ຽວຂ້ອງທັນທີ",
  R010: "ບັນຊີຢູ່ໃນລາຍຊື່ເຝົ້າລະວັງ (Watchlist) — ກະລຸນາຕິດຕາມການເຄື່ອນໄຫວເງິນເຂົ້າ-ອອກຂອງບັນຊີນີ້ເປັນພິເສດ",
  R011: "ບັນຊີມີປະຫວັດຖືກລາຍງານທຸຈະລິດຊ້ຳ — ຄວນໃຫ້ໜ່ວຍງານກວດສອບທຸຈະລິດຂອງທະນາຄານພິຈາລະນາເລັ່ງດ່ວນ",
  R012: "ບັນຊີກຳລັງຢູ່ລະຫວ່າງການສືບສວນທຸຈະລິດ — ກະລຸນາປະສານງານກັບທີມສືບສວນກ່ອນດຳເນີນການຕໍ່",
  R013: "ບັນຊີເຄີຍມີປະຫວັດຖືກລະງັບມາກ່ອນ — ກະລຸນາກວດສອບເງື່ອນໄຂການເປີດໃຊ້ຄືນ ແລະ ທີ່ມາຂອງທຸລະກຳນີ້",
  R014: "ໂອນລົວຕໍ່ເນື່ອງໃນ 5 ນາທີ — ກະລຸນາກວດສອບຊ່ອງທາງການສັ່ງໂອນ ແລະ ຢືນຢັນວ່າເຈົ້າຂອງບັນຊີເປັນຜູ້ທຳລາຍການແທ້",
  R015: "ໂອນກະຈາຍໄປຫຼາຍຜູ້ຮັບໃນໄລຍະສັ້ນ — ຄ້າຍການກະຈາຍເງິນອອກຈາກບັນຊີ ຄວນກວດສອບລາຍຊື່ບັນຊີຜູ້ຮັບທັງໝົດ",
  R016: "ມີການສອບຖາມເລກບັນຊີຖີ່ຜິດປົກກະຕິ — ຄວນກວດສອບພຶດຕິກຳການສຸ່ມເລກບັນຊີຈາກຕົ້ນທາງ",
  R017: "ບັນຊີຕິດສະຖານະລະງັບ ຫຼື ທຳລາຍການຜິດພາດຊ້ຳໆ — ກະລຸນາກວດສອບສາເຫດການຖືກປະຕິເສດ ແລະ ຄວາມປອດໄພຂອງບັນຊີ",
  R018: "ຈັງຫວະການໂອນຄົງທີ່ທຸກຮອບຜິດວິໄສມະນຸດ — ກະລຸນາກວດສອບ Device/IP/Session ວ່າເກີດຈາກໂປຣແກຣມສັ່ງໂອນອັດຕະໂນມັດ ຫຼື ການສວມຮອຍບັນຊີ",
  R019: "ຍອດໂອນສະສົມໃນ 5 ນາທີສູງຫຼາຍ — ກະລຸນາກວດສອບວົງເງິນອະນຸມັດ ແລະ ຢືນຢັນທຸລະກຳມູນຄ່າສູງກັບເຈົ້າຂອງບັນຊີ",
  R020: "ມີຄຳສັ່ງໂອນຊ້ອນກັນພ້ອມກັນ — ກະລຸນາກວດສອບຄວາມຜິດປົກກະຕິຂອງ Session ແລະ ການສົ່ງຄຳສັ່ງຊ້ຳ",
  R021: "ຮັບເງິນແລ້ວໂອນອອກເກືອບໝົດໃນ 60 ນາທີ — ຄ້າຍບັນຊີມ້າພັກເງິນຊົ່ວຄາວ ຄວນກວດສອບທັງຕົ້ນທາງ ແລະ ປາຍທາງ",
  R022: "ຮັບເງິນ P2P ຈາກຫຼາຍທະນາຄານພ້ອມກັນ — ກະລຸນາກວດສອບວ່າບັນຊີປາຍທາງເປັນບັນຊີມ້າຮັບລວມເງິນຂ້າມທະນາຄານຫຼືບໍ່",
  R023: "ລວມເງິນຈາກຫຼາຍຄົນແລ້ວໂອນອອກກ້ອນໃຫຍ່ — ຄ້າຍບັນຊີລວບລວມເງິນທຸຈະລິດເພື່ອສົ່ງຕໍ່ທອດຖັດໄປ ຄວນກວດສອບບັນຊີປາຍທາງ",
  R024: "ຮັບເງິນກ້ອນໃຫຍ່ແລ້ວແຕກຍ່ອຍກະຈາຍຫຼາຍບັນຊີ — ຄ້າຍການແຍກຍ່ອຍເງິນເພື່ອປິດບັງເສັ້ນທາງ ຄວນກວດສອບກຸ່ມຜູ້ຮັບປາຍທາງ",
  R025: "ຮັບເງິນຈາກຜູ້ໂອນໜ້າໃໝ່ຈຳນວນຫຼາຍໃນເວລາສັ້ນ — ຄວນກວດສອບວ່າກ່ຽວຂ້ອງກັບການຫຼອກລວງອອນລາຍ ຫຼື ການລະດົມເງິນຜິດກົດໝາຍຫຼືບໍ່",
  R026: "ໝຸນເງິນເຂົ້າ-ອອກຫຼາຍຮອບໃນມື້ດຽວ — ກະລຸນາກວດສອບລັກສະນະທຸລະກິດຂອງບັນຊີທຽບກັບປະລິມານເງິນໝຸນວຽນ",
  R027: "ບັນຊີງຽບດົນກັບມາເຄື່ອນໄຫວຍອດໃຫຍ່ກະທັນຫັນ — ຄວນກວດສອບວ່າບັນຊີຖືກນຳໄປຂາຍ/ໃຫ້ເຊົ່າເປັນບັນຊີມ້າ ຫຼື ຖືກສວມຮອຍຫຼືບໍ່",
  R028: "ຍອດເງິນເຂົ້າພຸ່ງສູງເກີນປະຫວັດປົກກະຕິຫຼາຍເທົ່າ — ກະລຸນາກວດສອບທີ່ມາຂອງເງິນໂອນເຂົ້າ ແລະ ຈຸດປະສົງຂອງຜູ້ຮັບ",
  R029: "ໂອນຍອດສູງໃນຊ່ວງເດິກ (00:00–05:00) — ມີຄວາມສ່ຽງບັນຊີຖືກສວມຮອຍຕອນເຈົ້າຂອງບັນຊີພັກຜ່ອນ ຄວນກວດສອບອຸປະກອນທີ່ໃຊ້ໂອນ",
  R031: "ໂອນຂ້າມປະເທດຄັ້ງທຳອິດດ້ວຍຍອດສູງ — ກະລຸນາກວດສອບເອກະສານຮອງຮັບ ແລະ ຈຸດປະສົງການໂອນຂ້າມປະເທດ",
  R032: "ປ່ຽນສະກຸນເງິນໂອນມູນຄ່າສູງກະທັນຫັນ — ກະລຸນາກວດສອບຄວາມສອດຄ່ອງກັບປະຫວັດທຸລະກຳຂອງລູກຄ້າ",
  R033: "ໂອນຫາຜູ້ຮັບໜ້າໃໝ່ຫຼາຍບັນຊີຕິດຕໍ່ກັນ — ຄວນກວດສອບວ່າເປັນການກະຈາຍເງິນອອກຈາກບັນຊີທີ່ຖືກສວມຮອຍຫຼືບໍ່",
  R034: "ບັນຊີທີ່ເຄີຍແຕ່ຮັບເງິນປ່ຽນມາໂອນກ້ອນໃຫຍ່ອອກ — ຄວນກວດສອບຜູ້ສັ່ງໂອນ ແລະ ບັນຊີປາຍທາງທີ່ຮັບເງິນ",
  R035: "ຍອດໂອນຊົນເພດານສູງສຸດຂອງລະດັບບັນຊີ — ກະລຸນາກວດສອບຄວາມຖືກຕ້ອງຂອງລະດັບ KYC ແລະ ທີ່ມາຂອງເງິນ",
  R036: "ໂອນຍອດເທົ່າກັນຊ້ຳໆຫຼາຍຮອບ — ຄ້າຍການແຍກຍອດໂອນຕາມເພດານ ຫຼື ຄຳສັ່ງໂອນຊ້ຳ ຄວນກວດສອບຍອດລວມທັງໝົດ",
  R037: "ຫຼາຍບັນຊີໂອນຍອດໃກ້ຄຽງກັນເຂົ້າບັນຊີດຽວ — ຄວນກວດສອບບັນຊີຜູ້ຮັບວ່າເປັນຈຸດລວມເງິນຈາກກຸ່ມບັນຊີຍ່ອຍຫຼືບໍ່",
  R038: "ໂອນຍອດນ້ອຍທົດສອບບັນຊີແລ້ວໂອນກ້ອນໃຫຍ່ຕາມທັນທີ — ຮູບແບບຄ້າຍການທົດສອບກ່ອນຖອນເງິນກ້ອນໃຫຍ່ ຄວນກວດສອບຄວາມຖືກຕ້ອງໂດຍດ່ວນ",
  R039: "ແຍກໂອນເງິນກ້ອນໃຫຍ່ກະຈາຍໄປຫຼາຍທະນາຄານ — ຄ້າຍການກະຈາຍເງິນຂ້າມທະນາຄານເພື່ອຫຼຸດການຕິດຕາມ ຄວນກວດສອບທຸກປາຍທາງ",
  R040: "ແຍກໂອນກະຈາຍຫຼາຍທະນາຄານຊ້ຳກັນຫຼາຍມື້ — ຄວນກວດສອບພຶດຕິກຳການໝຸນເງິນໄລຍະຍາວຂອງບັນຊີນີ້",
  R041: "ເງິນໂອນໝຸນວົນກັບຄືນຫາບັນຊີຕົ້ນທາງ — ຄ້າຍການສ້າງທຸລະກຳອຳພາງ ຫຼື ໝຸນເງິນເປັນວົງ ຄວນກວດສອບບັນຊີຕົວກາງ",
  R042: "ໂອນສົ່ງຕໍ່ກັນເປັນທອດໆ 3 ບັນຊີຂຶ້ນໄປ — ຄ້າຍການຟອກ/ປິດບັງເສັ້ນທາງເງິນຫຼາຍຊັ້ນ ຄວນກວດສອບຕ່ອງໂສ້ບັນຊີທີ່ກ່ຽວຂ້ອງ",
  R043: "ບັນຊີປາຍທາງຮັບເງິນຮ່ວມຈາກຫຼາຍບັນຊີສ່ຽງ — ມີຄວາມສ່ຽງສູງທີ່ຈະເປັນບັນຊີລວມເງິນຫຼັກຂອງເຄືອຂ່າຍ ຄວນກວດສອບເປັນພິເສດ",
  R044: "ກຸ່ມບັນຊີໂອນເງິນໝຸນວຽນກັນເອງເປັນວົງປິດ — ຄວນກວດສອບຄວາມສຳພັນຂອງກຸ່ມບັນຊີທັງໝົດໃນວົງຈອນນີ້",
  R045: "ບັນຊີເຊື່ອມໂຍງກັບຫຼາຍກຸ່ມບັນຊີສ່ຽງ — ຄວນກວດສອບເສັ້ນທາງເງິນຍ້ອນຫຼັງ ແລະ ພິຈາລະນາເພີ່ມເຂົ້າລາຍຊື່ເຝົ້າລະວັງ",
  R046: "ສອບຖາມຊື່ຫຼາຍບັນຊີຜິດປົກກະຕິໃນເວລາສັ້ນ — ຄວນກວດສອບພຶດຕິກຳການກວາດຫາບັນຊີເປົ້າໝາຍ",
  R047: "ບັນຊີປາຍທາງຕອນໂອນຈິງບໍ່ກົງກັບຕອນສອບຖາມຊື່ — ຄວນກວດສອບຄວາມຖືກຕ້ອງຂອງຄຳສັ່ງໂອນທັນທີ",
  R048: "ສອບຖາມບັນຊີຜິດພາດຊ້ຳໆຫຼາຍຄັ້ງ — ຄວນກວດສອບການສຸ່ມເດົາເລກບັນຊີຈາກຕົ້ນທາງ",
  R049: "ເຂົ້າໃຊ້ງານຈາກອຸປະກອນໃໝ່ແລ້ວສັ່ງໂອນເງິນ — ກະລຸນາກວດສອບວ່າເຈົ້າຂອງບັນຊີເປັນຜູ້ປ່ຽນອຸປະກອນເອງແທ້ຫຼືບໍ່",
  R050: "ຫາກໍ່ປ່ຽນລະຫັດຜ່ານ/MFA ກ່ອນໂອນເງິນ — ສັນຍານສ່ຽງການຍຶດບັນຊີ ຄວນຢືນຢັນຕົວຕົນເຈົ້າຂອງບັນຊີເປັນພິເສດ",
  C001: "ຮັບລວມເງິນຈາກຫຼາຍທະນາຄານແລ້ວໂອນອອກທັນທີ — ຮູບແບບບັນຊີມ້າທາງຜ່ານຊັດເຈນ ຄວນກວດສອບແລະປະສານທະນາຄານປາຍທາງໂດຍດ່ວນ",
  C002: "ໂອນຍອດພຸ່ງສູງຍາມເດິກຫາຜູ້ຮັບໃໝ່ — ມີໂອກາດສູງທີ່ບັນຊີຖືກສວມຮອຍ ຄວນກວດສອບອຸປະກອນ ແລະ ຕິດຕໍ່ຢືນຢັນກັບລູກຄ້າ",
  C003: "ໂອນລອງຍອດນ້ອຍແລ້ວໂອນໃຫຍ່ກ່ຽວຂ້ອງກັບບັນຊີເຝົ້າລະວັງ — ຄວນກວດສອບທຸລະກຳນີ້ເປັນກໍລະນີເລັ່ງດ່ວນ",
  C004: "ລວມເງິນໄວແລ້ວໂອນຕໍ່ໃຫ້ບັນຊີໃນກຸ່ມສ່ຽງ — ຄວນກວດສອບເຄືອຂ່າຍບັນຊີປາຍທາງທັນທີ",
  C005: "ໂອນລົວແລະກະຈາຍເງິນໄປຫຼາຍບັນຊີໃນບໍ່ເທົ່າໃດນາທີ — ຄວນກວດສອບວ່າເປັນການຖອນເງິນອອກຈາກບັນຊີທີ່ຖືກສວມຮອຍຫຼືບໍ່",
  C006: "ໂອນເງິນຍອດເທົ່າໆກັນວົນເປັນວົງກົມໃນ 60 ນາທີ — ຄວນກວດສອບກຸ່ມບັນຊີທີ່ໝຸນເງິນຮ່ວມກັນ",
  C007: "ບັນຊີງຽບດົນຮັບກ້ອນໃຫຍ່ແລ້ວແຕກຍ່ອຍທັນທີ — ຮູບແບບບັນຊີມ້າທີ່ຖືກປຸກກັບມາໃຊ້ ຄວນກວດສອບ KYC ແລະ ປາຍທາງທັນທີ",
  C008: "ອຸປະກອນໃໝ່ + ປ່ຽນລະຫັດຜ່ານ + ໂອນຍອດໃຫຍ່ທັນທີ — ສັນຍານບັນຊີຖືກຍຶດລະດັບສູງສຸດ ຄວນຢືນຢັນກັບເຈົ້າຂອງບັນຊີທັນທີ",
  A001: "ພຶດຕິກຳການໂອນຜິດແຜກຈາກປະຫວັດເດີມຂອງບັນຊີ — ກະລຸນາກວດສອບຍອດສະສົມ 60 ນາທີ, ຊ່ວງເວລາໂອນ ແລະ ຄວາມສຳພັນກັບຜູ້ຮັບທຽບກັບຂໍ້ມູນ KYC",
  A002: "ຮູບແບບທຸລະກຳແລະຍອດສະສົມຜິດປົກກະຕິຈາກເກນມາດຕະຖານ — ກະລຸນາກວດສອບທີ່ມາຂອງເງິນ, ທຽບຍອດໂອນສະສົມ 60 ນາທີກັບວົງເງິນປົກກະຕິຂອງລູກຄ້າ (KYC) ເປັນພິເສດ",
  A003: "ບັນຊີໃໝ່ໂອນຍອດສູງເກີນຄ່າປົກກະຕິຂອງເສັ້ນທາງທະນາຄານ — ຄວນກວດສອບຂໍ້ມູນການເປີດບັນຊີ ແລະ ທີ່ມາຂອງເງິນໂອນ",
  A004: "ຊອຍຍອດໂອນຫຼົບເພດານ ຫຼື ຜ່ານເງິນໄວຂ້າມທະນາຄານ — ຄວນກວດສອບລາຍການຍ່ອຍທັງໝົດລວມກັນ ແລະ ເສັ້ນທາງເງິນຕໍ່ທອດ",
  A005: "ພົບສັນຍານຄວາມສ່ຽງສູງສອດຄ່ອງກັນຫຼາຍດ້ານ — ຄວນຈັດເປັນກໍລະນີກວດສອບບູລິມະສິດສູງຂອງທະນາຄານ",
  A006: "ມີລາຍການຍົກເລີກ/ຕີກັບຍອດໃຫຍ່ຖີ່ຜິດປົກກະຕິ — ຄວນກວດສອບຄວາມຜິດປົກກະຕິຂອງການຊຳລະ ແລະ ບັນຊີຄູ່ກໍລະນີ",
  A007: "ຫຼາຍທະນາຄານໂອນເຂົ້າບັນຊີດຽວພ້ອມກັນໃນ 3 ນາທີ — ຄວນກວດສອບບັນຊີຜູ້ຮັບກ່ອນເງິນຖືກຖອນ ຫຼື ໂອນອອກຕໍ່",
  A008: "ໂອນເງິນອອກໄວຫຼາຍຜູ້ຮັບໃນ 15 ນາທີ — ຄວນກວດສອບວ່າເກີດຈາກການຖອນເງິນອອກຢ່າງໄວວາຫຼັງບັນຊີຖືກສວມຮອຍຫຼືບໍ່",
};

const LAO_SHORT_RULE_TITLES: Record<string, string> = {
  R001: "ບັນຊີປາຍທາງຢູ່ໃນລາຍການຈຳກັດສິດ",
  R002: "ໂອນຖີ່ຜິດປົກກະຕິໃນ 1 ນາທີ",
  R003: "ໂອນກ້ອນໃຫຍ່ຫາຜູ້ຮັບໃໝ່",
  R004: "ຮັບເງິນຈາກຫຼາຍຜູ້ໂອນ",
  R005: "ຍອດໂອນສູງກວ່າປະຫວັດເດີມ",
  R006: "ເງິນເຂົ້າແລ້ວໂອນອອກທັນທີ",
  R007: "ຄວາມຖີ່ການໂອນພຸ່ງສູງ",
  R008: "ເຊື່ອມໂຍງກັບກຸ່ມບັນຊີສ່ຽງ",
  R009: "ບັນຊີຜູ້ໂອນຢູ່ໃນລາຍການຈຳກັດສິດ",
  R010: "ຢູ່ໃນລາຍຊື່ເຝົ້າລະວັງ",
  R011: "ຖືກລາຍງານທຸຈະລິດຫຼາຍຄັ້ງ",
  R012: "ມີກໍລະນີສືບສວນທຸຈະລິດເປີດຢູ່",
  R013: "ເຄີຍມີປະຫວັດຖືກລະງັບບັນຊີ",
  R014: "ໂອນລົວໃນ 5 ນາທີ",
  R015: "ໂອນກະຈາຍຫຼາຍຜູ້ຮັບ",
  R016: "ກວດສອບບັນຊີຖີ່ໃນ 5 ນາທີ",
  R017: "ບັນຊີຖືກລະງັບ/ຜິດພາດຊ້ຳໆ",
  R018: "ຈັງຫວະການໂອນຄົງທີ່ຄືໂປຣແກຣມ",
  R019: "ຍອດສະສົມ 5 ນາທີສູງ",
  R020: "ສົ່ງຄຳສັ່ງໂອນຊ້ອນກັນພ້ອມກັນ",
  R021: "ຮັບເຂົ້າແລ້ວໂອນອອກເກືອບໝົດ",
  R022: "ຮັບເງິນຈາກຫຼາຍທະນາຄານ",
  R023: "ລວມເງິນແລ້ວໂອນອອກກ້ອນໃຫຍ່",
  R024: "ຮັບກ້ອນໃຫຍ່ແລ້ວແຕກຍ່ອຍ",
  R025: "ຮັບຈາກຜູ້ໂອນໃໝ່ຫຼາຍຄົນ",
  R026: "ໝຸນເງິນເຂົ້າ-ອອກຫຼາຍຮອບ",
  R027: "ບັນຊີງຽບດົນກັບມາໂອນກ້ອນໃຫຍ່",
  R028: "ຍອດເງິນເຂົ້າພຸ່ງສູງ",
  R029: "ໂອນຍອດໃຫຍ່ຍາມເດິກ",
  R031: "ໂອນຂ້າມປະເທດຄັ້ງທຳອິດ",
  R032: "ປ່ຽນໂອນສະກຸນເງິນຕ່າງປະເທດ",
  R033: "ໂອນຫາຜູ້ຮັບໃໝ່ຫຼາຍບັນຊີ",
  R034: "ບັນຊີຮັບຢ່າງດຽວປ່ຽນມາໂອນອອກ",
  R035: "ຍອດໂອນໃກ້ເພດານບັນຊີ",
  R036: "ໂອນຍອດເທົ່າກັນຊ້ຳໆ",
  R037: "ຫຼາຍຄົນໂອນຍອດໃກ້ຄຽງກັນເຂົ້າບັນຊີດຽວ",
  R038: "ໂອນລອງຍອດນ້ອຍແລ້ວໂອນກ້ອນໃຫຍ່",
  R039: "ແຍກໂອນຫຼາຍທະນາຄານ",
  R040: "ແຍກໂອນຫຼາຍທະນາຄານຊ້ຳຫຼາຍມື້",
  R041: "ໂອນເງິນໝຸນວົນກັບບັນຊີເດີມ",
  R042: "ໂອນຕໍ່ກັນເປັນທອດໆ 3+ ບັນຊີ",
  R043: "ປາຍທາງຮັບເງິນຮ່ວມຈາກຫຼາຍບັນຊີສ່ຽງ",
  R044: "ກຸ່ມບັນຊີໂອນໝຸນວຽນເປັນວົງປິດ",
  R045: "ເຊື່ອມໂຍງຫຼາຍກຸ່ມບັນຊີສ່ຽງ",
  R046: "ສອບຖາມຊື່ຫຼາຍບັນຊີໃນ 5 ນາທີ",
  R047: "ບັນຊີປາຍທາງບໍ່ກົງກັບຕອນສອບຖາມຊື່",
  R048: "ສອບຖາມບັນຊີຜິດພາດຊ້ຳໆ",
  R049: "ເຂົ້າລະບົບຈາກອຸປະກອນໃໝ່",
  R050: "ຫາກໍ່ປ່ຽນລະຫັດຜ່ານ/MFA",
  C001: "ບັນຊີມ້າຮັບລວມແລ້ວໂອນອອກ",
  C002: "ສ່ຽງບັນຊີຖືກສວມຮອຍຍາມເດິກ",
  C003: "ໂອນລອງຍອດນ້ອຍແລ້ວໂອນໃຫຍ່ (ເຝົ້າລະວັງ)",
  C004: "ລວມເງິນແລ້ວໂອນຕໍ່ໃຫ້ກຸ່ມສ່ຽງ",
  C005: "ໂອນລົວກະຈາຍຫຼາຍບັນຊີ",
  C006: "ໂອນຍອດໃກ້ຄຽງກັນວົນກັບໃນ 60 ນາທີ",
  C007: "ບັນຊີງຽບດົນຮັບກ້ອນໃຫຍ່ແລ້ວແຕກຍ່ອຍ",
  C008: "ອຸປະກອນໃໝ່ + ປ່ຽນລະຫັດ + ໂອນຍອດໃຫຍ່",
  A001: "ພຶດຕິກຳໂອນຜິດປົກກະຕິທຽບປະຫວັດ",
  A002: "ຮູບແບບທຸລະກຳຜິດປົກກະຕິ",
  A003: "ບັນຊີໃໝ່ໂອນຍອດສູງຜິດປົກກະຕິ",
  A004: "ຊອຍຍອດຫຼົບເພດານ/ຜ່ານເງິນໄວ",
  A005: "ສັນຍານສ່ຽງສູງຫຼາຍດ້ານພ້ອມກັນ",
  A006: "ຍົກເລີກ/ຕີກັບຖີ່ຜິດປົກກະຕິ",
  A007: "ຫຼາຍທະນາຄານໂອນເຂົ້າພ້ອມກັນໃນ 3 ນາທີ",
  A008: "ໂອນເງິນອອກໄວຫຼາຍຜູ້ຮັບໃນ 15 ນາທີ",
};

function buildConciseRuleDetail(
  rId: string,
  f: Record<string, string>,
  alert: WaShadowAlertItem,
  uniqueDrivers: string[],
  hasR022: boolean,
): string {
  const num = (k: string) => Number(f[k] || 0);
  const inBanksR = fmtBankList(f.R_INBANKS);
  const inBanksS = fmtBankList(f.S_INBANKS);
  const outBanks5 = fmtBankList(f.OUT_BANKS5M);
  const outBanks15 = fmtBankList(f.OUT_BANKS15M);
  const amtMajor = Number(alert.amount_minor ?? 0) / 100;

  switch (rId) {
    case "R002": {
      const parts: string[] = [];
      if (num("TX60S") > 0) parts.push(`${num("TX60S")} ລາຍການ ໃນ 1 ນາທີ`);
      if (outBanks5) parts.push(`ປາຍທາງ: ${outBanks5}`);
      return parts.join(" · ");
    }
    case "R004": {
      const parts: string[] = [];
      if (num("R_SEND60M") > 0) parts.push(`${num("R_SEND60M")} ຜູ້ໂອນ`);
      if (num("R_TX60M") > 0) parts.push(`${num("R_TX60M")} ລາຍການ ໃນ 60 ນາທີ`);
      if (num("R_IN60M_LAK") > 0) parts.push(`ລວມ ${fmtLak(num("R_IN60M_LAK"))}`);
      if (!hasR022 && inBanksR) parts.push(`ຈາກ: ${inBanksR}`);
      return parts.join(" · ");
    }
    case "R022": {
      const cnt = num("R_BANKCNT");
      if (inBanksR) return cnt > 0 ? `${cnt} ທະນາຄານ: ${inBanksR}` : `ຈາກ: ${inBanksR}`;
      return "";
    }
    case "R014": {
      const parts: string[] = [];
      if (num("TX300S") > 0) parts.push(`${num("TX300S")} ລາຍການ ໃນ 5 ນາທີ`);
      if (num("AMT5M_LAK") > 0) parts.push(`ລວມ ${fmtLak(num("AMT5M_LAK"))}`);
      if (outBanks5) parts.push(`ປາຍທາງ: ${outBanks5}`);
      return parts.join(" · ");
    }
    case "R015": {
      const cnt = num("RECV5M_P2P") || num("RECV5M");
      const parts: string[] = [];
      if (cnt > 0) parts.push(`${cnt} ຜູ້ຮັບ ໃນ 5 ນາທີ`);
      if (outBanks5) parts.push(`ປາຍທາງ: ${outBanks5}`);
      return parts.join(" · ");
    }
    case "R019": {
      const parts: string[] = [];
      if (num("AMT5M_LAK") > 0) parts.push(`ໂອນອອກ ${fmtLak(num("AMT5M_LAK"))}`);
      if (num("TX300S") > 0) parts.push(`${num("TX300S")} ລາຍການ ໃນ 5 ນາທີ`);
      if (outBanks5) parts.push(`ປາຍທາງ: ${outBanks5}`);
      return parts.join(" · ");
    }
    case "R006": {
      if (num("S_IN60M_LAK") > 0 && num("S_OUT15M_LAK") > 0) {
        const pct = num("OUT_PCT") > 0 ? ` (${num("OUT_PCT")}%)` : "";
        return `ຮັບ ${fmtLak(num("S_IN60M_LAK"))} ➔ ໂອນອອກ ${fmtLak(num("S_OUT15M_LAK"))}${pct} ໃນ 15 ນາທີ`;
      }
      return "";
    }
    case "R021": {
      if (num("S_IN60M_LAK") > 0 && num("S_OUT60M_LAK") > 0) {
        const pct = num("OUT_PCT") > 0 ? ` (${num("OUT_PCT")}%)` : "";
        return `ຮັບ ${fmtLak(num("S_IN60M_LAK"))} ➔ ໂອນອອກ ${fmtLak(num("S_OUT60M_LAK"))}${pct} ໃນ 60 ນາທີ`;
      }
      return "";
    }
    case "R023": {
      const parts: string[] = [];
      if (num("S_INSEND60M") > 0) parts.push(`ຮັບຈາກ ${num("S_INSEND60M")} ຜູ້ໂອນ`);
      if (inBanksS) parts.push(`(${inBanksS})`);
      if (amtMajor > 0) parts.push(`➔ ໂອນອອກ ${fmtLak(amtMajor)}`);
      return parts.join(" ");
    }
    case "R024": {
      const parts: string[] = [];
      if (num("S_IN60M_LAK") > 0) parts.push(`ຮັບ ${fmtLak(num("S_IN60M_LAK"))}`);
      if (num("RECV60M") > 0) parts.push(`➔ ກະຈາຍ ${num("RECV60M")} ຜູ້ຮັບ`);
      if (outBanks15) parts.push(`(${outBanks15})`);
      return parts.join(" ");
    }
    case "R025": {
      const parts: string[] = [];
      if (num("R_SEND60M") > 0) parts.push(`${num("R_SEND60M")} ຜູ້ໂອນ ໃນ 60 ນາທີ`);
      if (inBanksR) parts.push(`ຈາກ: ${inBanksR}`);
      return parts.join(" · ");
    }
    case "R005": {
      if (num("RATIO_MED") > 0) {
        const medTxt = num("MEDIAN_LAK") > 0 ? ` (ປົກກະຕິ ~${fmtLak(num("MEDIAN_LAK"))})` : "";
        return `ສູງກວ່າປະຫວັດ ${num("RATIO_MED")} ເທົ່າ${medTxt}`;
      }
      return "";
    }
    case "R007":
      return num("TX3600S") > 0 ? `${num("TX3600S")} ລາຍການ ໃນ 60 ນາທີ` : "";
    case "R017": {
      if (f.RESULT) return `ສະຖານະ: ${f.RESULT.toLowerCase().replace(/_/g, " ")}`;
      if (num("ABUSE5M") > 0) return `ຜິດພາດ ${num("ABUSE5M")} ຄັ້ງ ໃນ 5 ນາທີ`;
      return "";
    }
    case "R018": {
      const cnt = num("BOT_CNT") || num("S_OUT_CNT60M");
      const hasSpan = f.BOT_SPAN_SEC !== undefined;
      const spanTxt = hasSpan ? fmtLaoDurationSec(num("BOT_SPAN_SEC")) : "10 ນາທີ";
      const clkTxt = f.BOT_START && f.BOT_END ? ` (\`${f.BOT_START}\` – \`${f.BOT_END}\`)` : "";
      const parts: string[] = [];
      if (cnt > 0) {
        parts.push(`ໂອນຕໍ່ເນື່ອງ ${cnt} ຮອບ ພາຍໃນເວລາ ${spanTxt}${clkTxt}`);
      }
      if (f.BOT_AVG_GAP !== undefined) {
        const avg = num("BOT_AVG_GAP");
        const mn = num("BOT_MIN_GAP");
        const mx = num("BOT_MAX_GAP");
        if (mn === mx) {
          parts.push(`ໄລຍະຫ່າງເທົ່າກັນທຸກໆ ${fmtLaoDurationSec(avg)} ຕໍ່ຮອບ`);
        } else {
          parts.push(`ໄລຍະຫ່າງສະເລ່ຍທຸກໆ ${fmtLaoDurationSec(avg)} ຕໍ່ຮອບ (ຊ່ວງ ${fmtLaoDurationSec(mn)} – ${fmtLaoDurationSec(mx)})`);
        }
      }
      const outB = fmtBankList(f.OUT_BANKS60M || f.OUT_BANKS15M);
      if (outB) parts.push(`ປາຍທາງ: ${outB}`);
      return parts.join(" · ");
    }
    case "R028": {
      const parts: string[] = [];
      if (num("R_IN60M_LAK") > 0) parts.push(`ຮັບ ${fmtLak(num("R_IN60M_LAK"))} ໃນ 60 ນາທີ`);
      if (num("R_RATIO_MED") > 0) parts.push(`ສູງກວ່າເດີມ ${num("R_RATIO_MED")} ເທົ່າ`);
      if (inBanksR) parts.push(`ຈາກ: ${inBanksR}`);
      return parts.join(" · ");
    }
    case "R033":
      return num("NEW_RECV60M") > 0 ? `${num("NEW_RECV60M")} ຜູ້ຮັບໃໝ່ ໃນ 60 ນາທີ` : "";
    case "R036":
      return num("REPEAT10M") > 0 ? `ຊ້ຳ ${num("REPEAT10M")} ຄັ້ງ ໃນ 10 ນາທີ (ຍອດລະ ${fmtLak(amtMajor)})` : "";
    case "R039": {
      const parts: string[] = [];
      if (outBanks15) parts.push(`ປາຍທາງ: ${outBanks15}`);
      if (num("SPLIT15M_LAK") > 0) parts.push(`ລວມ ${fmtLak(num("SPLIT15M_LAK"))} ໃນ 15 ນາທີ`);
      return parts.join(" · ");
    }
    case "R008":
    case "R043":
    case "R045":
    case "C004":
      return num("G_SEEDS") > 0 ? `ເຊື່ອມໂຍງກັບ ${num("G_SEEDS")} ບັນຊີສ່ຽງ` : "";
    case "C001": {
      const parts: string[] = [];
      if (num("S_INSEND60M") > 0) parts.push(`ຮັບຈາກ ${num("S_INSEND60M")} ຜູ້ໂອນ`);
      if (inBanksS) parts.push(`(${inBanksS})`);
      if (num("OUT_PCT") > 0) parts.push(`➔ ໂອນອອກ ${num("OUT_PCT")}%`);
      return parts.join(" ");
    }
    case "C002": {
      const parts: string[] = [];
      if (num("RATIO_MED") > 0) parts.push(`ສູງກວ່າເດີມ ${num("RATIO_MED")} ເທົ່າ`);
      parts.push("ຫາຜູ້ຮັບໃໝ່ ຊ່ວງ 00:00–05:00");
      return parts.join(" · ");
    }
    case "C005": {
      const parts: string[] = [];
      if (num("TX300S") > 0) parts.push(`${num("TX300S")} ລາຍການ`);
      if (num("RECV5M") > 0) parts.push(`${num("RECV5M")} ຜູ້ຮັບ`);
      if (outBanks5) parts.push(`ປາຍທາງ: ${outBanks5}`);
      return parts.join(" · ");
    }
    case "A001":
    case "A002": {
      const parts: string[] = [];
      const sOut60 = num("S_OUT60M_LAK");
      const sOutCnt = num("S_OUT_CNT60M") || num("TX3600S");
      const outBanks60 = fmtBankList(f.OUT_BANKS60M);
      if (sOut60 > 0) {
        if (amtMajor > 0 && sOut60 > amtMajor) {
          const cntTxt = sOutCnt > 1 ? ` (ລວມ ${sOutCnt} ລາຍການ)` : "";
          parts.push(
            `ລາຍການນີ້ໂອນ ${fmtLak(amtMajor)} ແຕ່ຍອດໂອນອອກສະສົມຂອງບັນຊີໃນ 60 ນາທີລວມເຖິງ ${fmtLak(sOut60)}${cntTxt}`,
          );
        } else {
          parts.push(`ຍອດໂອນອອກສະສົມໃນ 60 ນາທີ ${fmtLak(sOut60)}`);
        }
      }
      if (num("RATIO_MED") >= 2) {
        const medTxt = num("MEDIAN_LAK") > 0 ? ` (ປົກກະຕິ ~${fmtLak(num("MEDIAN_LAK"))})` : "";
        parts.push(`ສູງກວ່າປະຫວັດປົກກະຕິ ${num("RATIO_MED")} ເທົ່າ${medTxt}`);
      }
      if (outBanks60 || outBanks15) parts.push(`ປາຍທາງ: ${outBanks60 || outBanks15}`);
      if (uniqueDrivers.length > 0) parts.push(`ປັດໄຈສ່ຽງ: ${uniqueDrivers.slice(0, 2).join(", ")}`);
      return parts.join(" · ");
    }
    case "A003": {
      const parts: string[] = [];
      if (f.PEER_SLOT === "NIGHT") parts.push("ຊ່ວງເດິກ");
      if (f.PEER_Z) parts.push(`ສູງກວ່າຄ່າເສັ້ນທາງ ${f.PEER_Z}x`);
      if (amtMajor > 0) parts.push(`ຍອດ ${fmtLak(amtMajor)}`);
      return parts.join(" · ");
    }
    case "A004": {
      if (num("BRIDGE_IN_LAK") > 0 && num("BRIDGE_OUT_LAK") > 0) {
        const b = fmtBankList(f.BRIDGE_BANKS);
        const pct = num("BRIDGE_PCT") > 0 ? ` (${num("BRIDGE_PCT")}%)` : "";
        return `ຮັບ ${fmtLak(num("BRIDGE_IN_LAK"))} ຈາກ ${num("BRIDGE_SEND")} ຜູ້ໂອນ${b ? ` (${b})` : ""} ➔ ໂອນອອກ ${fmtLak(num("BRIDGE_OUT_LAK"))}${pct} ໃນ 10 ນາທີ`;
      }
      if (num("SMURF_CNT") > 0) {
        const b = fmtBankList(f.SMURF_BANKS);
        const ceilTxt = num("SMURF_CEIL") > 0 ? ` ຕ່ຳກວ່າເພດານ ${fmtLak(num("SMURF_CEIL"))}` : "";
        return `ຊອຍໂອນ ${num("SMURF_CNT")} ຄັ້ງ${ceilTxt} · ລວມ ${fmtLak(num("SMURF_LAK"))} ໃນ 30 ນາທີ${b ? ` · ປາຍທາງ: ${b}` : ""}`;
      }
      return "";
    }
    case "A005": {
      const parts: string[] = [];
      if (num("FUSION_BRAINS") > 0) parts.push(`ສອດຄ່ອງ ${num("FUSION_BRAINS")} ມິຕິ (ຄະແນນ ${num("FUSION_SCORE")}/100)`);
      else if (num("SUP_CONF") > 0) parts.push(`ຄະແນນຮູບແບບຄວາມສ່ຽງ ${num("SUP_CONF")}/100`);
      if (num("RATIO_MED") >= 3) parts.push(`ສູງກວ່າເດີມ ${num("RATIO_MED")} ເທົ່າ`);
      if (outBanks15) parts.push(`ປາຍທາງ: ${outBanks15}`);
      return parts.join(" · ");
    }
    case "A006": {
      const parts: string[] = [];
      if (num("REV_CNT") > 0) parts.push(`${num("REV_CNT")} ຄັ້ງ ໃນ 30 ນາທີ`);
      if (num("REV_LAK") > 0) parts.push(`ລວມ ${fmtLak(num("REV_LAK"))}`);
      const b = fmtBankList(f.REV_BANKS);
      if (b) parts.push(`ປາຍທາງ: ${b}`);
      return parts.join(" · ");
    }
    case "A007": {
      const parts: string[] = [];
      if (num("SYNC_SEND") > 0) parts.push(`${num("SYNC_SEND")} ຜູ້ໂອນ (${num("SYNC_TX")} ລາຍການ) ໃນ 3 ນາທີ`);
      if (num("SYNC_LAK") > 0) parts.push(`ລວມ ${fmtLak(num("SYNC_LAK"))}`);
      const b = fmtBankList(f.SYNC_BANKS);
      if (b) parts.push(`ຈາກ: ${b}`);
      return parts.join(" · ");
    }
    case "R011":
    case "R012":
    case "R013":
    case "R049":
    case "R050":
    case "C008": {
      const sb = fmtBankList(f.SIG_BANKS);
      return sb ? `ແຈ້ງຈາກທະນາຄານສະມາຊິກ: ${sb}` : "";
    }
    case "A008": {
      const parts: string[] = [];
      if (num("DRAIN_LAK") > 0) parts.push(`ໂອນອອກ ${fmtLak(num("DRAIN_LAK"))} ໃນ 15 ນາທີ`);
      if (num("DRAIN_RECV") > 0) parts.push(`${num("DRAIN_RECV")} ຜູ້ຮັບ`);
      if (num("DRAIN_RATIO") > 0) parts.push(`ສູງກວ່າເດີມ ${num("DRAIN_RATIO")} ເທົ່າ`);
      const b = fmtBankList(f.DRAIN_BANKS);
      if (b) parts.push(`ປາຍທາງ: ${b}`);
      return parts.join(" · ");
    }
    default:
      return "";
  }
}

const safeEqual = (a: string, b: string) =>
  a.length > 0 && a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));

function maskPhoneFromWid(raw: unknown): string {
  const digits = String(raw ?? "").replace(/@.*$/, "").replace(/\D/g, "");
  const last4 = digits.slice(-4) || "0000";
  return `•••• ${last4}`;
}

export class WahaWhatsAppPortalService {
  private readonly wahaUrl: string;
  private readonly wahaApiKey: string;
  private readonly wahaSessionName: string;
  private readonly sessions = new Map<string, LiveQrSession>();
  private state: LiveConfigState;

  constructor(
    wahaUrl: string,
    wahaApiKey = "",
    private readonly stateFile?: string,
    wahaSessionName = DEFAULT_WAHA_SESSION,
  ) {
    this.wahaUrl = wahaUrl.replace(/\/+$/, "");
    this.wahaApiKey = wahaApiKey;
    this.wahaSessionName = wahaSessionName;
    this.state = this.loadState();
  }

  private loadState(): LiveConfigState {
    if (this.stateFile && existsSync(this.stateFile)) {
      try {
        const parsed = JSON.parse(readFileSync(this.stateFile, "utf8")) as Partial<LiveConfigState>;
        const configurations = parsed.configurations ?? {};
        const enabledSinceByConnection = { ...(parsed.enabledSinceByConnection ?? {}) };
        let dirty = false;
        const nowIso = new Date().toISOString();
        for (const [connId, cfg] of Object.entries(configurations)) {
          if (cfg?.enabled && !enabledSinceByConnection[connId]) {
            enabledSinceByConnection[connId] = nowIso;
            dirty = true;
          }
        }
        const loaded: LiveConfigState = {
          bankByConnection: parsed.bankByConnection ?? {},
          scopeByConnection: parsed.scopeByConnection ?? {},
          configurations,
          testRuns: parsed.testRuns ?? {},
          enabledSinceByConnection,
          dispatchedAlerts: parsed.dispatchedAlerts ?? {},
        };
        if (dirty && this.stateFile) {
          mkdirSync(dirname(this.stateFile), { recursive: true });
          writeFileSync(this.stateFile, JSON.stringify(loaded, null, 2), { encoding: "utf8", mode: 0o600 });
        }
        return loaded;
      } catch {
        // Fall back to empty zero-mock state
      }
    }
    return {
      bankByConnection: {},
      scopeByConnection: {},
      configurations: {},
      testRuns: {},
      enabledSinceByConnection: {},
      dispatchedAlerts: {},
    };
  }

  private saveState(): void {
    if (!this.stateFile) return;
    mkdirSync(dirname(this.stateFile), { recursive: true });
    writeFileSync(this.stateFile, JSON.stringify(this.state, null, 2), { encoding: "utf8", mode: 0o600 });
  }

  private nextRevision(prev: string): string {
    const n = Number(prev.replace(/^rev-/, "").split("-")[0]) || 0;
    return `rev-${n + 1}-${randomBytes(3).toString("hex")}`;
  }

  private checkCsrf(caller: WaCaller, headerToken: string | undefined): void {
    if (!headerToken || !safeEqual(headerToken, caller.csrfToken)) {
      throw new WaHttpError(403, "forbidden");
    }
  }

  private checkManage(caller: WaCaller): void {
    if (!caller.canManage) throw new WaHttpError(403, "forbidden");
  }

  private isBankPermitted(caller: WaCaller, bank: string): boolean {
    if (bank === "All permitted members") return caller.members.length > 0;
    return caller.members.includes(bank);
  }

  private wahaHeaders(extra: Record<string, string> = {}): Record<string, string> {
    return {
      ...(this.wahaApiKey ? { "X-Api-Key": this.wahaApiKey } : {}),
      ...extra,
    };
  }

  private async wahaJson(method: string, path: string, body?: unknown, timeoutMs = 8000): Promise<{ status: number; data: any }> {
    let res: Response;
    try {
      res = await fetch(`${this.wahaUrl}${path}`, {
        method,
        signal: AbortSignal.timeout(timeoutMs),
        headers: this.wahaHeaders({
          Accept: "application/json",
          ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
        }),
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      });
    } catch {
      throw new WaHttpError(503, "unavailable");
    }
    const text = await res.text();
    let data: any = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      data = text;
    }
    return { status: res.status, data };
  }

  private async wahaQrPng(sessionName: string): Promise<string | null> {
    try {
      const res = await fetch(
        `${this.wahaUrl}/api/${encodeURIComponent(sessionName)}/auth/qr?format=image`,
        {
          method: "GET",
          signal: AbortSignal.timeout(6000),
          headers: this.wahaHeaders({ Accept: "image/png" }),
        },
      );
      if (!res.ok) return null;
      const buf = Buffer.from(await res.arrayBuffer());
      if (buf.length < 24 || buf.length > 1_500_000) return null;
      // Verify PNG magic header (89 50 4E 47 0D 0A 1A 0A)
      if (buf[0] !== 0x89 || buf[1] !== 0x50 || buf[2] !== 0x4e || buf[3] !== 0x47) return null;
      return `data:image/png;base64,${buf.toString("base64")}`;
    } catch {
      return null;
    }
  }

  private mapWahaSessionToConnection(raw: any): WaConnection | null {
    if (!raw || typeof raw !== "object") return null;
    const name = typeof raw.name === "string" && raw.name ? raw.name : this.wahaSessionName;
    const wahaStatus = String(raw.status ?? "").toUpperCase();
    // Do not list unlinked/empty brand-new sessions that have never connected
    const me = raw.me && typeof raw.me === "object" ? raw.me : null;
    if (!me && wahaStatus !== "WORKING" && !this.state.bankByConnection[name]) {
      return null;
    }
    let status: WaConnection["status"] = "disconnected";
    if (wahaStatus === "WORKING") status = "connected";
    else if (wahaStatus === "SCAN_QR_CODE" || wahaStatus === "STARTING") status = "reconnect-required";
    else if (wahaStatus === "FAILED") status = "failed";

    const bankId = this.state.bankByConnection[name] ?? "BCEL";
    const displayName =
      (typeof me?.pushName === "string" && me.pushName.trim()) ||
      (typeof me?.name === "string" && me.name.trim()) ||
      `WhatsApp (${bankId})`;

    return {
      id: name,
      providerId: PROVIDER.id,
      bankId,
      displayName,
      maskedPhone: maskPhoneFromWid(me?.id ?? me?.phone ?? ""),
      status,
      lastActivityAt: new Date().toISOString(),
    };
  }

  private async fetchLiveConnections(): Promise<WaConnection[]> {
    const { status, data } = await this.wahaJson("GET", "/api/sessions?all=true");
    if (status === 401 || status === 403) throw new WaHttpError(503, "unavailable");
    if (status >= 500) throw new WaHttpError(503, "unavailable");
    const list = Array.isArray(data) ? data : [];
    const out: WaConnection[] = [];
    for (const item of list) {
      const conn = this.mapWahaSessionToConnection(item);
      if (conn) out.push(conn);
    }
    return out;
  }

  private async getConnectionInScope(caller: WaCaller, connectionId: string): Promise<WaConnection> {
    const conns = await this.fetchLiveConnections();
    const conn = conns.find((c) => c.id === connectionId);
    if (!conn) throw new WaHttpError(404, "unavailable");
    if (!caller.members.includes(conn.bankId)) throw new WaHttpError(403, "forbidden");
    return conn;
  }

  private ensureConfig(connectionId: string): WaConfiguration {
    if (!this.state.configurations[connectionId]) {
      this.state.configurations[connectionId] = {
        connectionId,
        destinationIds: [],
        enabled: false,
        revision: "rev-1",
        updatedAt: new Date().toISOString(),
        lastTest: null,
      };
      this.saveState();
    }
    return this.state.configurations[connectionId];
  }

  // 1. GET /api/portal/whatsapp?bank=<scope>
  async bootstrap(caller: WaCaller, bankParam: string): Promise<Record<string, unknown>> {
    const bank = bankParam || "All permitted members";
    if (!this.isBankPermitted(caller, bank)) throw new WaHttpError(403, "forbidden");
    const allConns = await this.fetchLiveConnections();
    const connections = allConns.filter(
      (c) => caller.members.includes(c.bankId) && (bank === "All permitted members" || c.bankId === bank),
    );
    return {
      schemaVersion: 1,
      environment: "production",
      csrfToken: caller.csrfToken,
      providers: [PROVIDER],
      connections,
    };
  }

  // 2. POST /api/portal/whatsapp/sessions
  async beginSession(
    caller: WaCaller,
    csrfHeader: string | undefined,
    body: { providerId?: unknown; connectionId?: unknown; bank?: unknown },
  ): Promise<WaSession> {
    this.checkCsrf(caller, csrfHeader);
    this.checkManage(caller);
    const providerId = typeof body.providerId === "string" ? body.providerId : "";
    if (providerId !== PROVIDER.id) throw new WaHttpError(404, "unavailable");

    const requestedBank = typeof body.bank === "string" && body.bank ? body.bank : caller.members[0];
    const isAllScope = requestedBank === "All permitted members" && caller.members.length > 1;
    const bank = requestedBank === "All permitted members" ? caller.members[0] : requestedBank;
    if (!caller.members.includes(bank)) throw new WaHttpError(403, "forbidden");

    const wahaSession =
      typeof body.connectionId === "string" && body.connectionId
        ? body.connectionId
        : this.wahaSessionName;

    // Remember which bank (and scope) owns this WhatsApp session
    this.state.bankByConnection[wahaSession] = bank;
    this.state.scopeByConnection[wahaSession] = isAllScope ? "ALL" : bank;
    this.saveState();

    // Check current WAHA session state
    const existing = await this.wahaJson("GET", `/api/sessions/${encodeURIComponent(wahaSession)}`);
    const wasConnectedBefore = existing.status === 200 && String(existing.data?.status ?? "").toUpperCase() === "WORKING";

    if (existing.status === 404) {
      const created = await this.wahaJson("POST", "/api/sessions", { name: wahaSession, start: true });
      if (created.status >= 400 && created.status !== 409 && created.status !== 422) {
        throw new WaHttpError(503, "unavailable");
      }
    } else if (!wasConnectedBefore) {
      await this.wahaJson("POST", `/api/sessions/${encodeURIComponent(wahaSession)}/start`, {});
    }

    const id = `wa-sess-${randomUUID()}`;
    const expiresAt = new Date(Date.now() + 120_000).toISOString();
    const rec: LiveQrSession = {
      id,
      providerId: PROVIDER.id,
      wahaSession,
      bankId: bank,
      actorSubject: caller.subject,
      expiresAt,
      cancelled: false,
      wasConnectedBefore,
    };
    this.sessions.set(id, rec);
    return this.buildSessionDto(rec);
  }

  private async buildSessionDto(rec: LiveQrSession): Promise<WaSession> {
    const instructions = [
      "Open WhatsApp on your phone.",
      "Tap Settings -> Linked Devices -> Link a Device.",
      "Scan this live QR code to link your WhatsApp account.",
    ];
    if (rec.cancelled) {
      return { id: rec.id, providerId: rec.providerId, state: "cancelled", expiresAt: rec.expiresAt, qrImageDataUrl: null, connection: null, instructions };
    }
    if (Date.parse(rec.expiresAt) <= Date.now()) {
      return { id: rec.id, providerId: rec.providerId, state: "expired", expiresAt: rec.expiresAt, qrImageDataUrl: null, connection: null, instructions };
    }

    const { status, data } = await this.wahaJson("GET", `/api/sessions/${encodeURIComponent(rec.wahaSession)}`);
    if (status >= 500) {
      return { id: rec.id, providerId: rec.providerId, state: "failed", expiresAt: rec.expiresAt, qrImageDataUrl: null, connection: null, instructions };
    }
    const wahaStatus = String(data?.status ?? "").toUpperCase();
    if (wahaStatus === "WORKING") {
      const conn = this.mapWahaSessionToConnection(data);
      if (conn) {
        this.ensureConfig(conn.id);
        return { id: rec.id, providerId: rec.providerId, state: "connected", expiresAt: rec.expiresAt, qrImageDataUrl: null, connection: conn, instructions };
      }
    }
    if (wahaStatus === "SCAN_QR_CODE") {
      const qr = await this.wahaQrPng(rec.wahaSession);
      if (qr) {
        return { id: rec.id, providerId: rec.providerId, state: "waiting-scan", expiresAt: rec.expiresAt, qrImageDataUrl: qr, connection: null, instructions };
      }
    }
    if (wahaStatus === "FAILED") {
      return { id: rec.id, providerId: rec.providerId, state: "failed", expiresAt: rec.expiresAt, qrImageDataUrl: null, connection: null, instructions };
    }
    // STARTING or waiting for QR PNG to render
    return { id: rec.id, providerId: rec.providerId, state: "waiting-qr", expiresAt: rec.expiresAt, qrImageDataUrl: null, connection: null, instructions };
  }

  private getStoredSession(caller: WaCaller, sessionId: string): LiveQrSession {
    const rec = this.sessions.get(sessionId);
    if (!rec) throw new WaHttpError(404, "unavailable");
    if (rec.actorSubject !== caller.subject || !caller.members.includes(rec.bankId)) {
      throw new WaHttpError(403, "forbidden");
    }
    return rec;
  }

  // 3. GET /api/portal/whatsapp/sessions/:id
  async getSession(caller: WaCaller, sessionId: string): Promise<WaSession> {
    return this.buildSessionDto(this.getStoredSession(caller, sessionId));
  }

  // 4. POST /api/portal/whatsapp/sessions/:id/refresh
  async refreshSession(caller: WaCaller, csrfHeader: string | undefined, sessionId: string): Promise<WaSession> {
    this.checkCsrf(caller, csrfHeader);
    this.checkManage(caller);
    const prev = this.getStoredSession(caller, sessionId);
    prev.cancelled = true;
    if (!prev.wasConnectedBefore) {
      await this.wahaJson("POST", `/api/sessions/${encodeURIComponent(prev.wahaSession)}/restart`, {}).catch(() => null);
    }
    const id = `wa-sess-${randomUUID()}`;
    const fresh: LiveQrSession = {
      id,
      providerId: prev.providerId,
      wahaSession: prev.wahaSession,
      bankId: prev.bankId,
      actorSubject: caller.subject,
      expiresAt: new Date(Date.now() + 120_000).toISOString(),
      cancelled: false,
      wasConnectedBefore: prev.wasConnectedBefore,
    };
    this.sessions.set(id, fresh);
    return this.buildSessionDto(fresh);
  }

  // 5. DELETE /api/portal/whatsapp/sessions/:id
  async cancelSession(caller: WaCaller, csrfHeader: string | undefined, sessionId: string): Promise<void> {
    this.checkCsrf(caller, csrfHeader);
    this.checkManage(caller);
    const rec = this.getStoredSession(caller, sessionId);
    rec.cancelled = true;
    // Never stop an already connected account when cancelling a QR dialog
    if (!rec.wasConnectedBefore) {
      await this.wahaJson("POST", `/api/sessions/${encodeURIComponent(rec.wahaSession)}/stop`, {}).catch(() => null);
    }
  }

  // 6. GET /api/portal/whatsapp/connections/:id/destinations
  async getDestinations(caller: WaCaller, connectionId: string): Promise<{ destinations: WaDestination[] }> {
    const conn = await this.getConnectionInScope(caller, connectionId);
    if (conn.status !== "connected") return { destinations: [] };

    // Try WAHA `/api/{session}/groups` first, fallback to `/api/{session}/chats` filtered to `@g.us`
    let list: any[] = [];
    const gRes = await this.wahaJson("GET", `/api/${encodeURIComponent(conn.id)}/groups?limit=100`);
    if (gRes.status === 200 && Array.isArray(gRes.data)) {
      list = gRes.data;
    } else if (gRes.status === 200 && gRes.data && typeof gRes.data === "object") {
      list = Object.values(gRes.data);
    } else {
      const cRes = await this.wahaJson("GET", `/api/${encodeURIComponent(conn.id)}/chats?limit=100`);
      if (cRes.status === 200 && Array.isArray(cRes.data)) {
        list = cRes.data.filter((c: any) => String(c?.id?._serialized ?? c?.id ?? "").endsWith("@g.us"));
      }
    }

    const destinations: WaDestination[] = [];
    const seen = new Set<string>();
    for (const item of list) {
      const jid = String(item?.id?._serialized ?? item?.id ?? item?.JID ?? "").trim().slice(0, 256);
      if (!jid || seen.has(jid)) continue;
      seen.add(jid);
      const rawName = [item?.subject, item?.Subject, item?.name, item?.Name]
        .map((v) => (typeof v === "string" ? v.trim() : ""))
        .find((v) => v.length > 0);
      const name = (rawName || jid).slice(0, 160);
      destinations.push({ id: jid, name, access: "available" });
      if (destinations.length >= 900) break;
    }
    return { destinations };
  }

  // 7. GET /api/portal/whatsapp/connections/:id/configuration
  async getConfiguration(caller: WaCaller, connectionId: string): Promise<WaConfiguration> {
    await this.getConnectionInScope(caller, connectionId);
    return this.ensureConfig(connectionId);
  }

  // 8. PUT /api/portal/whatsapp/connections/:id/configuration/destinations
  async saveDestinations(
    caller: WaCaller,
    csrfHeader: string | undefined,
    connectionId: string,
    body: { destinationIds?: unknown; revision?: unknown },
  ): Promise<WaConfiguration> {
    this.checkCsrf(caller, csrfHeader);
    this.checkManage(caller);
    const conn = await this.getConnectionInScope(caller, connectionId);
    if (conn.status !== "connected") throw new WaHttpError(409, "disconnected");

    const cfg = this.ensureConfig(connectionId);
    if (typeof body.revision !== "string" || body.revision !== cfg.revision) {
      throw new WaHttpError(409, "conflict");
    }
    if (!Array.isArray(body.destinationIds) || !body.destinationIds.every((x) => typeof x === "string" && x.length > 0)) {
      throw new WaHttpError(400, "failed");
    }
    const ids = [...new Set(body.destinationIds)];
    const { destinations } = await this.getDestinations(caller, connectionId);
    for (const id of ids) {
      if (!destinations.some((d) => d.id === id && d.access === "available")) {
        throw new WaHttpError(409, "destination-lost");
      }
    }

    const next: WaConfiguration = {
      ...cfg,
      destinationIds: ids,
      enabled: false, // Changing destinations ALWAYS pauses automation
      revision: this.nextRevision(cfg.revision),
      updatedAt: new Date().toISOString(),
    };
    delete this.state.enabledSinceByConnection[connectionId];
    this.state.configurations[connectionId] = next;
    this.saveState();
    return next;
  }

  // 9. PUT /api/portal/whatsapp/connections/:id/configuration/automation
  async setAutomation(
    caller: WaCaller,
    csrfHeader: string | undefined,
    connectionId: string,
    body: { enabled?: unknown; revision?: unknown },
  ): Promise<WaConfiguration> {
    this.checkCsrf(caller, csrfHeader);
    this.checkManage(caller);
    const conn = await this.getConnectionInScope(caller, connectionId);
    const cfg = this.ensureConfig(connectionId);
    if (typeof body.revision !== "string" || body.revision !== cfg.revision) {
      throw new WaHttpError(409, "conflict");
    }
    if (typeof body.enabled !== "boolean") throw new WaHttpError(400, "failed");
    if (body.enabled) {
      if (conn.status !== "connected") throw new WaHttpError(409, "disconnected");
      if (cfg.destinationIds.length === 0) throw new WaHttpError(409, "destination-lost");
      const { destinations } = await this.getDestinations(caller, connectionId);
      for (const id of cfg.destinationIds) {
        if (!destinations.some((d) => d.id === id && d.access === "available")) {
          throw new WaHttpError(409, "destination-lost");
        }
      }
    }
    const nowIso = new Date().toISOString();
    if (body.enabled && !cfg.enabled) {
      this.state.enabledSinceByConnection[connectionId] = nowIso;
    } else if (!body.enabled) {
      delete this.state.enabledSinceByConnection[connectionId];
    }
    const next: WaConfiguration = {
      ...cfg,
      enabled: body.enabled,
      revision: this.nextRevision(cfg.revision),
      updatedAt: nowIso,
    };
    this.state.configurations[connectionId] = next;
    this.saveState();
    return next;
  }

  // 10. POST /api/portal/whatsapp/connections/:id/disconnect
  async disconnect(caller: WaCaller, csrfHeader: string | undefined, connectionId: string): Promise<WaConnection> {
    this.checkCsrf(caller, csrfHeader);
    this.checkManage(caller);
    const conn = await this.getConnectionInScope(caller, connectionId);
    await this.wahaJson("POST", `/api/sessions/${encodeURIComponent(conn.id)}/logout`, {}).catch(() => null);
    await this.wahaJson("POST", `/api/sessions/${encodeURIComponent(conn.id)}/stop`, {}).catch(() => null);
    const cfg = this.ensureConfig(connectionId);
    delete this.state.enabledSinceByConnection[connectionId];
    this.state.configurations[connectionId] = {
      ...cfg,
      enabled: false,
      revision: this.nextRevision(cfg.revision),
      updatedAt: new Date().toISOString(),
    };
    this.saveState();
    return { ...conn, status: "disconnected", lastActivityAt: new Date().toISOString() };
  }

  // 11. POST /api/portal/whatsapp/connections/:id/test-messages
  async sendTest(
    caller: WaCaller,
    csrfHeader: string | undefined,
    connectionId: string,
    body: { destinationIds?: unknown; revision?: unknown; requestId?: unknown },
  ): Promise<WaTestRun> {
    this.checkCsrf(caller, csrfHeader);
    this.checkManage(caller);
    const conn = await this.getConnectionInScope(caller, connectionId);
    if (conn.status !== "connected") throw new WaHttpError(409, "disconnected");
    const cfg = this.ensureConfig(connectionId);
    if (typeof body.revision !== "string" || body.revision !== cfg.revision) {
      throw new WaHttpError(409, "conflict");
    }
    if (typeof body.requestId !== "string" || !body.requestId || body.requestId.length > 128) {
      throw new WaHttpError(400, "failed");
    }
    const existing = this.state.testRuns[body.requestId];
    if (existing) {
      if (existing.connectionId !== connectionId) throw new WaHttpError(409, "conflict");
      const { bankId: _b, ...pub } = existing;
      return pub;
    }
    if (!Array.isArray(body.destinationIds) || body.destinationIds.length === 0) {
      throw new WaHttpError(400, "failed");
    }
    const ids = [...new Set(body.destinationIds.filter((x): x is string => typeof x === "string" && x.length > 0))];
    const { destinations } = await this.getDestinations(caller, connectionId);
    for (const id of ids) {
      if (!destinations.some((d) => d.id === id && d.access === "available")) {
        throw new WaHttpError(409, "destination-lost");
      }
    }

    let okCount = 0;
    const nowLao = formatLaoDateTime(new Date(Date.now() + 7 * 3600_000).toISOString());
    const text = [
      "🟢 *LAPNet | LMPS Secure — ທົດສອບການເຊື່ອມຕໍ່ສຳເລັດ*",
      "`ສະຖານະ: ພ້ອມໃຊ້ງານ` · `ໂໝດ: ແຈ້ງເຕືອນອັດຕະໂນມັດ 24/7`",
      "",
      `• *ຂອບເຂດສະມາຊິກ:* ${conn.bankId}`,
      `• *ວັນ-ເວລາທົດສອບ:* ${nowLao}`,
      "• *ລາຍລະອຽດ:* ກຸ່ມນີ້ພ້ອມຮັບການແຈ້ງເຕືອນທຸລະກຳທີ່ມີຄວາມສ່ຽງສູງແລ້ວ (ຂໍ້ຄວາມທົດສອບ ບໍ່ມີຂໍ້ມູນລູກຄ້າ)",
    ].join("\n");
    for (const chatId of ids) {
      const sent = await this.wahaJson("POST", "/api/sendText", {
        session: conn.id,
        chatId,
        text,
      });
      if (sent.status >= 200 && sent.status < 300) okCount++;
    }

    const status: WaTestRun["status"] = okCount === ids.length ? "delivered" : okCount > 0 ? "unknown" : "failed";
    const run: WaTestRun = {
      requestId: body.requestId,
      connectionId,
      destinationIds: ids,
      status,
      updatedAt: new Date().toISOString(),
    };
    this.state.testRuns[run.requestId] = { ...run, bankId: conn.bankId };
    this.state.configurations[connectionId] = { ...cfg, lastTest: run };
    this.saveState();
    return run;
  }

  // 12. GET /api/portal/whatsapp/test-messages/:requestId
  async getTestStatus(caller: WaCaller, requestId: string): Promise<WaTestRun> {
    const rec = this.state.testRuns[requestId];
    if (!rec) throw new WaHttpError(404, "unavailable");
    if (!caller.members.includes(rec.bankId)) throw new WaHttpError(403, "forbidden");
    const { bankId: _b, ...pub } = rec;
    return pub;
  }

  hasActiveAutomation(): boolean {
    return Object.values(this.state.configurations).some(
      (cfg) => Boolean(cfg?.enabled && Array.isArray(cfg.destinationIds) && cfg.destinationIds.length > 0),
    );
  }

  getAutoDispatchStats(): {
    activeConnections: number;
    dispatchedTotal: number;
    enabledSinceByConnection: Record<string, string>;
  } {
    const activeConnections = Object.values(this.state.configurations).filter(
      (cfg) => Boolean(cfg?.enabled && cfg.destinationIds.length > 0),
    ).length;
    return {
      activeConnections,
      dispatchedTotal: Object.keys(this.state.dispatchedAlerts).length,
      enabledSinceByConnection: { ...this.state.enabledSinceByConnection },
    };
  }

  formatHighRiskAlertMessage(
    alert: WaShadowAlertItem,
    ruleCatalog: WaRuleCatalogInfo[],
    portalBaseUrl?: string,
  ): string {
    const from = String(alert.from_member ?? "UNKNOWN").trim();
    const to = String(alert.to_member ?? "UNKNOWN").trim();
    const reasons = Array.isArray(alert.reason_codes)
      ? alert.reason_codes.filter((reason) => typeof reason === "string")
      : [];
    const inquiry = reasons.includes("FACT:EVENT_KIND=INQUIRY");
    const sourceId = String(alert.source_id ?? "").trim();
    const eventId = String(alert.event_id ?? "").trim();
    const reqId = inquiry ? `INQUIRY-${alert.id}` : sourceId ? `${from}-${sourceId}` : eventId ? `EV-${eventId}` : alert.id;
    const ccy = String(alert.currency || "LAK").trim().toUpperCase();
    const minor = Number(alert.amount_minor ?? 0);
    const majorAmount = minor / 100;
    const hasFraction = minor % 100 !== 0;
    const amountNum = majorAmount.toLocaleString("en-US", {
      minimumFractionDigits: ccy === "LAK" && !hasFraction ? 0 : 2,
      maximumFractionDigits: 2,
    });
    const amountLabel = ccy === "LAK" ? `${amountNum} ກີບ (LAK)` : `${amountNum} ${ccy}`;
    const formattedTime = formatLaoDateTime(String(alert.source_txtime || alert.created_at || new Date().toISOString()));
    const score = readShadowAlertDecisionScore(alert.reason_codes);
    const scoreLabel = score ? `${score.value}/100` : "ບໍ່ມີຂໍ້ມູນ";
    const evidence = readShadowAlertDecisionEvidence(alert.reason_codes, alert.matched_rules);
    const evidenceLabel = evidence?.data_readiness === "PARTIAL" ? "ມີບາງສ່ວນ" : "ບໍ່ມີຜົນປະເມີນ";
    const familyLabels = evidence?.families.map((family) => LAO_EVIDENCE_FAMILIES[family]).join(", ");
    const rules = Array.isArray(alert.matched_rules) ? alert.matched_rules : [];
    const entityHash = String(alert.entity_hash_prefix12 ?? "").trim();
    const ruleMap = new Map(ruleCatalog.map((r) => [r.id, r]));
    const facts = parseAlertFacts(reasons);
    const nonFactReasons = reasons.filter((rc) => !rc.startsWith("FACT:"));
    const hasR022 = rules.includes("R022");

    const mlDrivers = nonFactReasons
      .map((rc) => LAO_ML_DRIVER_LABELS[rc])
      .filter((v): v is string => Boolean(v));
    const uniqueDrivers = [...new Set(mlDrivers)].slice(0, 3);

    const criteriaLines: string[] = [];
    const defaultGuidance =
      "ກະລຸນາກວດສອບປະຫວັດບັນຊີ, ທີ່ມາຂອງເງິນ ແລະ ຄວາມສຳພັນລະຫວ່າງຜູ້ໂອນ–ຜູ້ຮັບເປັນກໍລະນີພິເສດ";
    if (rules.length > 0) {
      rules.forEach((rId, idx) => {
        const shortTitle =
          LAO_SHORT_RULE_TITLES[rId] ??
          LAO_PLAIN_RULE_EXPLANATIONS[rId]?.title ??
          ruleMap.get(rId)?.name ??
          "ພຶດຕິກຳທຸລະກຳຜິດປົກກະຕິ";
        const detail = buildConciseRuleDetail(rId, facts, alert, uniqueDrivers, hasR022);
        const fallback = LAO_PLAIN_RULE_EXPLANATIONS[rId]?.why || "";
        const infoText = detail || fallback;
        const guidance = LAO_BANK_REVIEW_GUIDANCE[rId] ?? defaultGuidance;
        criteriaLines.push(`${idx + 1}. *${shortTitle}* (\`${rId}\`)`);
        if (infoText) criteriaLines.push(`   • *ລາຍລະອຽດ:* ${infoText}`);
        criteriaLines.push(`   • *ຂໍ້ສັງເກດໃຫ້ທະນາຄານພິຈາລະນາ:* ${guidance}`);
      });
    } else if (nonFactReasons.length > 0) {
      nonFactReasons.forEach((rc, idx) => {
        const rId = rc.split("_")[0];
        const shortTitle =
          LAO_SHORT_RULE_TITLES[rId] ?? LAO_PLAIN_RULE_EXPLANATIONS[rId]?.title ?? "ເຂົ້າເງື່ອນໄຂຄວາມສ່ຽງ";
        const detail = buildConciseRuleDetail(rId, facts, alert, uniqueDrivers, hasR022);
        const guidance = LAO_BANK_REVIEW_GUIDANCE[rId] ?? defaultGuidance;
        criteriaLines.push(`${idx + 1}. *${shortTitle}* (\`${rId}\`)`);
        if (detail) criteriaLines.push(`   • *ລາຍລະອຽດ:* ${detail}`);
        criteriaLines.push(`   • *ຂໍ້ສັງເກດໃຫ້ທະນາຄານພິຈາລະນາ:* ${guidance}`);
      });
    } else {
      criteriaLines.push("1. *ຮູບແບບທຸລະກຳມີຄວາມສ່ຽງສູງ*");
      criteriaLines.push(`   • *ຂໍ້ສັງເກດໃຫ້ທະນາຄານພິຈາລະນາ:* ${defaultGuidance}`);
    }

    // Build explicit 60-minute cumulative account summary so single-tx amount vs cumulative 60m total is unmistakable
    const summaryLines: string[] = [];
    const sOut60 = Number(facts.S_OUT60M_LAK || 0);
    const sOutCnt = Number(facts.S_OUT_CNT60M || facts.TX3600S || 0);
    const rIn60 = Number(facts.R_IN60M_LAK || 0);
    const rTxCnt = Number(facts.R_TX60M || 0);
    const rSendCnt = Number(facts.R_SEND60M || 0);
    const isReceiverOnly = rules.length > 0 && rules.every((r) => RECEIVER_CENTRIC_RULES.has(r));

    if (sOut60 > 0 && (!isReceiverOnly || rIn60 === 0)) {
      const cntTxt = sOutCnt > 0 ? ` (ລວມ ${sOutCnt} ລາຍການ)` : "";
      summaryLines.push(`• *ຍອດໂອນອອກສະສົມ 60 ນາທີ (ບັນຊີຜູ້ໂອນ):* *${fmtLak(sOut60)}*${cntTxt}`);
      if (facts.S_WIN_START && facts.S_WIN_END && sOutCnt >= 2) {
        const spanTxt =
          facts.S_WIN_SPAN_SEC !== undefined ? ` (${fmtLaoDurationSec(Number(facts.S_WIN_SPAN_SEC))})` : "";
        summaryLines.push(`• *ຊ່ວງເວລາໂອນຕໍ່ເນື່ອງ:* \`${facts.S_WIN_START}\` – \`${facts.S_WIN_END}\`${spanTxt}`);
      }
      const outB = fmtBankList(facts.OUT_BANKS60M || facts.OUT_BANKS15M);
      if (outB) summaryLines.push(`• *ທະນາຄານປາຍທາງ (60 ນາທີ):* ${outB}`);
    }
    if (rIn60 > 0 && (isReceiverOnly || rules.some((r) => RECEIVER_CENTRIC_RULES.has(r)))) {
      const cntParts: string[] = [];
      if (rTxCnt > 0) cntParts.push(`${rTxCnt} ລາຍການ`);
      if (rSendCnt > 0) cntParts.push(`ຈາກ ${rSendCnt} ຜູ້ໂອນ`);
      const cntTxt = cntParts.length > 0 ? ` (${cntParts.join(" · ")})` : "";
      summaryLines.push(`• *ຍອດຮັບເງິນສະສົມ 60 ນາທີ (ບັນຊີຜູ້ຮັບ):* *${fmtLak(rIn60)}*${cntTxt}`);
      if (facts.R_WIN_START && facts.R_WIN_END && rTxCnt >= 2) {
        const spanTxt =
          facts.R_WIN_SPAN_SEC !== undefined ? ` (${fmtLaoDurationSec(Number(facts.R_WIN_SPAN_SEC))})` : "";
        summaryLines.push(`• *ຊ່ວງເວລາຮັບເງິນຕໍ່ເນື່ອງ:* \`${facts.R_WIN_START}\` – \`${facts.R_WIN_END}\`${spanTxt}`);
      }
      const inB = fmtBankList(facts.R_INBANKS);
      if (inB) {
        const bCnt = Number(facts.R_BANKCNT || 0);
        summaryLines.push(`• *ທະນາຄານຕົ້ນທາງ (60 ນາທີ):* ${bCnt > 0 ? `${bCnt} ທະນາຄານ: ${inB}` : inB}`);
      }
    }

    // Build per-round forensic breakdown (ຮອບ 1..N) with clock time, +Δ interval, route, and LAK amount
    const sRounds = parseForensicRounds(facts.S_ROUNDS);
    const rRounds = parseForensicRounds(facts.R_ROUNDS);
    const chosenRounds = isReceiverOnly
      ? rRounds.length >= 2
        ? rRounds
        : sRounds
      : sRounds.length >= 2
        ? sRounds
        : rRounds;
    const totalRoundCnt = isReceiverOnly ? rTxCnt || chosenRounds.length : sOutCnt || chosenRounds.length;
    const roundLines: string[] = [];
    if (chosenRounds.length >= 2) {
      const hdrNote =
        totalRoundCnt > chosenRounds.length
          ? `ສະແດງ ${chosenRounds.length} ຮອບລ່າສຸດ ຈາກທັງໝົດ ${totalRoundCnt} ຮອບ`
          : `ທັງໝົດ ${chosenRounds.length} ຮອບ`;
      roundLines.push("", `*ແຍກລາຍລະອຽດແຕ່ລະຮອບ (${hdrNote})*`);
      chosenRounds.forEach((rd, idx) => {
        const gapTxt =
          rd.roundNo === 1 || (idx === 0 && rd.gapSec === 0)
            ? "ເລີ່ມຕົ້ນ"
            : `ຫ່າງຮອບກ່ອນ +${fmtLaoDurationSec(rd.gapSec)}`;
        const curTag = idx === chosenRounds.length - 1 ? " *(ລາຍການນີ້)*" : "";
        roundLines.push(
          `• ຮອບ ${rd.roundNo} (\`${rd.clock}\` | ${gapTxt}): ${rd.from} ➔ ${rd.to} · *${fmtLak(rd.lak)}*${curTag}`,
        );
      });
    }

    const condCount = Math.max(1, rules.length || nonFactReasons.length);
    const refLine = entityHash ? `\`${reqId}\` · Hash: \`${entityHash}\`` : `\`${reqId}\``;
    const lines = [
      "🔴 *LAPNet | LMPS Secure — ແຈ້ງເຕືອນຄວາມສ່ຽງສູງ*",
      `\`ຄວາມສ່ຽງ: ສູງ\` · \`ຄະແນນປະເມີນ: ${scoreLabel}\` · \`ແຈ້ງເຕືອນເທົ່ານັ້ນ — ໃຫ້ທະນາຄານພິຈາລະນາເປັນພິເສດ\``,
      `• *ຫຼັກຖານປະເມີນ* ${evidenceLabel} · ຍັງບໍ່ຢືນຢັນການສໍ້ໂກງ`,
      ...(familyLabels ? [`• *ກຸ່ມສັນຍານທີ່ອາດຊ້ອນກັນ* ${familyLabels}`] : []),
      "• ຍັງຂາດຂໍ້ມູນຢືນຢັນຄວາມຄົບຖ້ວນຂອງປະຫວັດ ແລະ ຄວາມທັນສະໄໝຂອງຂໍ້ມູນ",
      "",
      inquiry ? "*ລາຍການສອບຖາມທີ່ກະຕຸ້ນແຈ້ງເຕືອນ*" : "*ລາຍການລ່າສຸດທີ່ກະຕຸ້ນແຈ້ງເຕືອນ*",
      `• *ເສັ້ນທາງ:* ${from} ➔ ${to}`,
      ...(inquiry ? [] : [`• *ຍອດໂອນລາຍການນີ້:* *${amountLabel}*`]),
      `• *ເວລາທຸລະກຳ:* ${formattedTime}`,
      `• *ເລກອ້າງອີງ:* ${refLine}`,
    ];
    if (Number(facts.EVIDENCE_CONFLICTS ?? 0) > 0) {
      lines.push("• *ຂໍ້ສັງເກດ:* ພົບຂໍ້ມູນຫຼັກຖານບາງສ່ວນບໍ່ກົງກັນ — ກະລຸນາກວດລາຍລະອຽດໃນ Portal");
    }
    if (summaryLines.length > 0) {
      lines.push("", "*ພາບລວມສະສົມຂອງບັນຊີ (ໃນຮອບ 60 ນາທີ)*", ...summaryLines);
    }
    lines.push("", `*ສາເຫດແຈ້ງເຕືອນລະອຽດ (${condCount} ຂໍ້)*`, ...criteriaLines);
    if (roundLines.length > 0) {
      lines.push(...roundLines);
    }
    if (portalBaseUrl) {
      lines.push(
        "",
        "*ເປີດເບິ່ງລາຍລະອຽດ:*",
        inquiry ? `${portalBaseUrl.replace(/\/+$/, "")}/#alerts` : `${portalBaseUrl.replace(/\/+$/, "")}/#transactions/${encodeURIComponent(reqId)}`,
      );
    }
    return lines.join("\n");
  }

  private connectionMatchesAlert(connectionId: string, connBankId: string, alert: WaShadowAlertItem): boolean {
    const f = String(alert.from_member ?? "").trim().toUpperCase();
    const t = String(alert.to_member ?? "").trim().toUpperCase();
    const excluded = new Set(
      (process.env.LMPS_PORTAL_EXCLUDED_MEMBERS ?? "EASYTAX")
        .split(",")
        .map((s) => s.trim().toUpperCase())
        .filter(Boolean),
    );
    if (excluded.has(f) || excluded.has(t)) return false;
    const scope = this.state.scopeByConnection[connectionId];
    if (scope === "ALL") return true;
    const b = connBankId.trim().toUpperCase();
    return b === f || b === t;
  }

  private recordAlertDispatched(key: string): void {
    this.state.dispatchedAlerts[key] = new Date().toISOString();
    const keys = Object.keys(this.state.dispatchedAlerts);
    if (keys.length > 2000) {
      for (const oldKey of keys.slice(0, keys.length - 2000)) {
        delete this.state.dispatchedAlerts[oldKey];
      }
    }
    this.saveState();
  }

  async dispatchOpenAlerts(
    alerts: WaShadowAlertItem[],
    ruleCatalog: WaRuleCatalogInfo[],
    portalBaseUrl?: string,
  ): Promise<{ sent: number; skipped: number }> {
    if (!this.hasActiveAutomation() || alerts.length === 0) {
      return { sent: 0, skipped: 0 };
    }
    let liveConns: WaConnection[];
    try {
      liveConns = await this.fetchLiveConnections();
    } catch {
      return { sent: 0, skipped: 0 };
    }

    let sent = 0;
    let skipped = 0;
    // Process oldest-first so multi-alert bursts arrive in chronological order
    const ordered = [...alerts].reverse();

    for (const conn of liveConns) {
      if (conn.status !== "connected") continue;
      const cfg = this.state.configurations[conn.id];
      if (!cfg?.enabled || cfg.destinationIds.length === 0) continue;
      const sinceIso = this.state.enabledSinceByConnection[conn.id];
      const sinceMs = sinceIso ? Date.parse(sinceIso) : 0;

      for (const alert of ordered) {
        if (!alert?.id) continue;
        const key = `${conn.id}:${alert.id}`;
        if (this.state.dispatchedAlerts[key]) {
          skipped++;
          continue;
        }
        if (!this.connectionMatchesAlert(conn.id, conn.bankId, alert)) {
          skipped++;
          continue;
        }
        const createdMs = Date.parse(String(alert.created_at || alert.observed_at || ""));
        if (sinceMs > 0 && Number.isFinite(createdMs) && createdMs < sinceMs) {
          skipped++;
          continue;
        }

        const text = this.formatHighRiskAlertMessage(alert, ruleCatalog, portalBaseUrl);
        let deliveredAny = false;
        for (const chatId of cfg.destinationIds) {
          try {
            const res = await this.wahaJson("POST", "/api/sendText", {
              session: conn.id,
              chatId,
              text,
            });
            if (res.status >= 200 && res.status < 300) deliveredAny = true;
          } catch {
            // Retry on next cycle if all destinations failed
          }
        }
        if (deliveredAny) {
          this.recordAlertDispatched(key);
          sent++;
        }
      }
    }
    return { sent, skipped };
  }

  async dispatchSingleAlertNow(
    caller: WaCaller,
    csrfHeader: string | undefined,
    alert: WaShadowAlertItem,
    ruleCatalog: WaRuleCatalogInfo[],
    portalBaseUrl?: string,
  ): Promise<{ sentDestinations: number; connectionId: string }> {
    this.checkCsrf(caller, csrfHeader);
    this.checkManage(caller);
    const liveConns = await this.fetchLiveConnections();
    const targetConn = liveConns.find((c) => {
      const cfg = this.state.configurations[c.id];
      return (
        c.status === "connected" &&
        caller.members.includes(c.bankId) &&
        Boolean(cfg && cfg.destinationIds.length > 0)
      );
    });
    if (!targetConn) throw new WaHttpError(409, "disconnected");
    const cfg = this.state.configurations[targetConn.id]!;
    const text = this.formatHighRiskAlertMessage(alert, ruleCatalog, portalBaseUrl);
    let sentDestinations = 0;
    for (const chatId of cfg.destinationIds) {
      const res = await this.wahaJson("POST", "/api/sendText", {
        session: targetConn.id,
        chatId,
        text,
      });
      if (res.status >= 200 && res.status < 300) sentDestinations++;
    }
    if (sentDestinations === 0) throw new WaHttpError(503, "unavailable");
    this.recordAlertDispatched(`${targetConn.id}:${alert.id}`);
    return { sentDestinations, connectionId: targetConn.id };
  }
}
