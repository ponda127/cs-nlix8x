// 숙소별 청소 일정 데이터를 만들어 site/p/<slug>/data.enc 로 암호화해 저장한다.
// 외부 의존성 없이 Node 20+ 내장 fetch·WebCrypto만 사용한다.
//
// 숙소 이름·ID·캘린더 주소·암호화 키는 모두 비밀값 CONFIG(JSON)에만 있다. 저장소와 실행 기록(로그)에는
// 숙소를 알아볼 수 있는 정보를 남기지 않는다 (로그에는 "숙소 1, 2…" 순번만 찍는다).
//
// CONFIG 형식:
// {
//   "pmsApi": "https://…/graphql",          // source "pms" 숙소용 예약 시스템 주소
//   "guestsKey": "<base64url 16 또는 32바이트>",     // guests.enc (입실 인원) 복호화 키
//   "properties": [
//     { "slug": "…", "key": "<base64url 16 또는 32바이트>", "name": "…", "busy": 4, "typeOrder": [],
//       "alertRooms": ["301"],                // (선택) 이 객실 청소가 있는 날은 달력에 빨간색으로 표시
//       "source": "pms", "id": "<숙소 ID>" },
//     { "slug": "…", "key": "…", "name": "…", "busy": 2, "source": "ical", "sourceLabel": "OTA 캘린더",
//       "memoCsv": "<메모 시트 CSV 주소>",
//       "rooms": [{ "name": "독채", "type": "", "feeds": [{ "url": "https://…ics", "include": "^Reserved" }] }] }
//   ]
// }
// source "pms" 숙소는 PMS_ID / PMS_PASSWORD 비밀값으로 로그인한다.
//
// 규칙:
//   - 청소 대상 = 그날 예정 퇴실하는 예약. 취소 제외, 같은 게스트가 같은 객실에 바로 이어 묵는 연박 제외,
//     같은 날 같은 객실은 한 번만 센다.
//   - 게스트 이름·금액은 결과에 넣지 않는다.
//   - 지난 기록은 기존 파일에서 보존(누적)하고, 새로 받은 범위만 바꾼다.

import { readFile, writeFile, mkdir } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { webcrypto as wc } from "node:crypto";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const KST = 9 * 3600 * 1000;
const DAY = 24 * 3600 * 1000;

// ---------- 날짜 (모두 KST 기준 "YYYY-MM-DD") ----------
const kstDate = (ms) => new Date(ms + KST).toISOString().slice(0, 10);
const kstTime = (ms) => new Date(ms + KST).toISOString().slice(11, 16);
const kstMidnight = (y, m, d) => Date.UTC(y, m - 1, d) - KST; // m: 1~12, 범위 밖 값은 Date.UTC가 넘겨준다
const addDays = (key, n) => kstDate(kstMidnight(...key.split("-").map(Number)) + n * DAY);
const nightsBetween = (a, b) => Math.round((kstMidnight(...b.split("-").map(Number)) - kstMidnight(...a.split("-").map(Number))) / DAY);

// ---------- 네트워크: 시간 제한 + 일시 오류 재시도 ----------
async function fetchRetry(url, opts = {}, tries = 3) {
  for (let i = 1; ; i++) {
    try {
      const res = await fetch(url, { ...opts, signal: AbortSignal.timeout(30000) });
      if (res.status >= 500 && i < tries) throw new Error(`HTTP ${res.status}`);
      return res;
    } catch (e) {
      if (i >= tries) throw e;
      await new Promise((r) => setTimeout(r, 3000 * i));
    }
  }
}

// ---------- 암호화 (AES-GCM, 키 길이에 따라 128/256비트, 브라우저 WebCrypto와 같은 형식) ----------
const b64e = (u8) => Buffer.from(u8).toString("base64url");
const b64d = (s) => new Uint8Array(Buffer.from(s, "base64url"));
const aesKey = (k, use) => wc.subtle.importKey("raw", b64d(k), "AES-GCM", false, [use]);

export async function encryptJson(obj, key) {
  const iv = wc.getRandomValues(new Uint8Array(12));
  const ct = await wc.subtle.encrypt({ name: "AES-GCM", iv }, await aesKey(key, "encrypt"), new TextEncoder().encode(JSON.stringify(obj)));
  return JSON.stringify({ v: 1, iv: b64e(iv), ct: b64e(new Uint8Array(ct)) });
}
export async function decryptJson(text, key) {
  const box = JSON.parse(text);
  const pt = await wc.subtle.decrypt({ name: "AES-GCM", iv: b64d(box.iv) }, await aesKey(key, "decrypt"), b64d(box.ct));
  return JSON.parse(new TextDecoder().decode(pt));
}
async function readEnc(path, key) {
  try { return await decryptJson(await readFile(path, "utf8"), key); } catch { return null; }
}

// ---------- 예약 시스템(PMS) ----------
function pmsClient(api) {
  async function gql(query, variables, token) {
    const res = await fetchRetry(api, {
      method: "POST",
      headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) },
      body: JSON.stringify({ query, variables }),
    });
    const text = await res.text();
    let body;
    try { body = JSON.parse(text); } catch { throw new Error(`예약 시스템 응답 오류 HTTP ${res.status}`); }
    if (body.errors?.length) throw new Error(`예약 시스템 오류: ${body.errors.map((e) => e.message).join(" / ")}`);
    return body.data;
  }
  let token = null;
  async function login() {
    if (token) return token;
    const identity = process.env.PMS_ID, password = process.env.PMS_PASSWORD;
    if (!identity || !password) throw new Error("PMS_ID / PMS_PASSWORD 가 설정되지 않았습니다.");
    const data = await gql(`mutation signIn($input: SignInInput!) { signIn(input: $input) { token { accessToken refreshToken } } }`, { input: { identity, password } });
    token = data?.signIn?.token?.accessToken;
    if (!token) throw new Error("예약 시스템 로그인 실패");
    return token;
  }
  const RES = `
    query($a: ID!, $f: ReservationQueryFilter, $first: Int, $after: String) {
      getAccommodationReservations(accommodationId: $a, filter: $f, first: $first, after: $after) {
        edges { node {
          id type isCancelled isMerged status guestName
          useStartAt useExpireAt intendedUseStartAt intendedUseExpireAt
          room { name } roomType { name } intendedRoomType { name }
        } }
        pageInfo { hasNextPage endCursor }
      }
    }`;
  return {
    async reservations(accId, dateFilterType, fromMs, toMs, extra = {}) {
      const t = await login(), out = [];
      let after = null;
      for (let page = 0; page < 200; page++) {
        const data = await gql(RES, {
          a: accId,
          f: { dateFrom: new Date(fromMs).toISOString(), dateTo: new Date(toMs).toISOString(), dateFilterType, includeMerged: true, ...extra },
          first: 100, // 객실이 많은 숙소는 500건이면 예약 시스템 내부 요청 크기 제한(100KB)에 걸린다
          after,
        }, t);
        const conn = data.getAccommodationReservations;
        out.push(...conn.edges.map((e) => e.node));
        if (!conn.pageInfo.hasNextPage) return out;
        after = conn.pageInfo.endCursor;
      }
      throw new Error("예약 목록 페이지가 너무 많습니다.");
    },
    async accommodation(accId) {
      const data = await gql(`query($id: ID!) { getSingleAccommodation(id: $id) { defaultCheckOut rooms { name roomType { name } } } }`, { id: accId }, await login());
      return data.getSingleAccommodation;
    },
  };
}

const typeOf = (r) => r.roomType?.name || r.intendedRoomType?.name || "미정";

function pmsCheckouts(reservations, defaultCheckOut) {
  const live = reservations.filter((r) => !r.isCancelled && !r.isMerged);
  // 같은 게스트가 퇴실일에 같은 객실로 이어 묵으면(연박) 청소 대상이 아니다. 다른 객실로 옮기면 비운 객실은 청소한다.
  const cont = (r) => `${r.guestName}|${r.room?.name}`;
  const starts = new Set(live.filter((r) => r.guestName && r.room?.name).map((r) => `${cont(r)}|${kstDate(r.intendedUseStartAt ?? r.useStartAt)}`));
  return live
    .map((r) => {
      // 예정 퇴실일 기준 (일찍 나간 예약도 예정일에 잡힌다)
      const expire = r.intendedUseExpireAt ?? r.useExpireAt;
      const checkin = kstDate(r.intendedUseStartAt ?? r.useStartAt);
      const date = kstDate(expire);
      if (r.guestName && r.room?.name && starts.has(`${cont(r)}|${date}`)) return null;
      const row = { date, room: r.room?.name || "미배정", type: typeOf(r), checkin, nights: nightsBetween(checkin, date) };
      if (r.type === "rent") row.kind = "대실";
      if (kstTime(expire) !== defaultCheckOut) row.time = kstTime(expire);
      return row;
    })
    .filter(Boolean);
}

// 숙박·취소 = 예정 일정의 박마다 1건, 입실 = 지난 날은 실제 입실한 건만 · 오늘 이후는 예약 기준
function pmsDailyStats(reservations, checkouts, fromKey, toKey, today) {
  const stats = emptyStats(fromKey, toKey);
  const bump = (k, f) => { if (stats[k]) stats[k][f]++; };
  for (const r of reservations) {
    if (r.isMerged) continue;
    const s = kstDate(r.intendedUseStartAt ?? r.useStartAt), e = kstDate(r.intendedUseExpireAt ?? r.useExpireAt);
    if (r.type === "rent") { if (!r.isCancelled) bump(s, "rent"); continue; }
    for (let k = s; k < e; k = addDays(k, 1)) bump(k, r.isCancelled ? "cancel" : "stay");
    if (r.isCancelled) continue;
    if (r.status === "CHECKED_IN" && r.useStartAt) bump(kstDate(r.useStartAt), "checkin");
    else if (s >= today) bump(s, "checkin");
  }
  for (const c of checkouts) bump(c.date, "checkout");
  return stats;
}

// ---------- OTA 캘린더(iCal) ----------
function parseIcal(text) {
  const events = [];
  let ev = null;
  for (const line of text.replace(/\r?\n[ \t]/g, "").split(/\r?\n/)) {
    if (line === "BEGIN:VEVENT") ev = {};
    else if (line === "END:VEVENT") { if (ev) events.push(ev); ev = null; }
    else if (ev) {
      const i = line.indexOf(":");
      if (i > 0) ev[line.slice(0, i).split(";")[0].toUpperCase()] = line.slice(i + 1);
    }
  }
  return events;
}
function icalDate(v) {
  const m = v && v.match(/^(\d{4})(\d{2})(\d{2})(?:T(\d{2})(\d{2})(\d{2})(Z?))?/);
  if (!m) return null;
  if (!m[4]) return `${m[1]}-${m[2]}-${m[3]}`;
  const utc = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]);
  return kstDate(m[7] ? utc : utc - KST);
}
async function icalStays(prop) {
  const stays = [], problems = [];
  for (const room of prop.rooms) {
    for (const [i, f] of (room.feeds || []).entries()) {
      try {
        const res = await fetchRetry(f.url, { headers: { "user-agent": "Mozilla/5.0 cleaning-schedule" } });
        const text = await res.text();
        if (!res.ok || !text.includes("BEGIN:VCALENDAR")) throw new Error(`HTTP ${res.status}`);
        const include = f.include ? new RegExp(f.include, "i") : null;
        for (const ev of parseIcal(text)) {
          if (include && !include.test(`${ev.SUMMARY || ""} ${ev.DESCRIPTION || ""}`)) continue;
          const start = icalDate(ev.DTSTART), end = icalDate(ev.DTEND);
          if (start && end && end > start) stays.push({ room: room.name, type: room.type || "", start, end });
        }
      } catch (e) { problems.push(`캘린더 ${i + 1}: ${e.message}`); }
    }
  }
  return { stays, problems };
}
const icalCheckouts = (stays) => stays.map((s) => ({ date: s.end, room: s.room, type: s.type, checkin: s.start, nights: nightsBetween(s.start, s.end) }));

function icalDailyStats(stays, checkouts, fromKey, toKey) {
  const stats = emptyStats(fromKey, toKey);
  const bump = (k, f) => { if (stats[k]) stats[k][f]++; };
  const nights = new Set(), ins = new Set();
  for (const s of stays) {
    for (let k = s.start; k < s.end; k = addDays(k, 1)) if (!nights.has(`${s.room}|${k}`)) { nights.add(`${s.room}|${k}`); bump(k, "stay"); }
    if (!ins.has(`${s.room}|${s.start}`)) { ins.add(`${s.room}|${s.start}`); bump(s.start, "checkin"); }
  }
  for (const c of checkouts) bump(c.date, "checkout");
  return stats;
}

// 입실 인원: 이 PC의 수집 작업이 올린 guests.enc 와 입실·퇴실 날짜로 맞춘다. 못 맞추면 guests null ("인원 확인 전")
function arrivals(stays, guestList) {
  const seen = new Set();
  return stays
    .filter((s) => { const k = `${s.start}|${s.room}`; if (seen.has(k)) return false; seen.add(k); return true; })
    .map((s) => {
      const g = guestList.find((x) => x.checkin === s.start && x.checkout === s.end) || guestList.find((x) => x.checkin === s.start);
      const row = { date: s.start, room: s.room, checkout: s.end, nights: nightsBetween(s.start, s.end), guests: g ? g.guests : null };
      if (g) Object.assign(row, { adults: g.adults ?? null, children: g.children ?? 0, infants: g.infants ?? 0, pets: g.pets ?? 0 });
      return row;
    })
    .sort((a, b) => (a.date + a.room).localeCompare(b.date + b.room));
}

// ---------- 공통 ----------
function emptyStats(fromKey, toKey) {
  const stats = {};
  for (let k = fromKey; k <= toKey; k = addDays(k, 1)) stats[k] = { stay: 0, rent: 0, cancel: 0, checkin: 0, checkout: 0 };
  return stats;
}
const dedupe = (rows) => {
  const seen = new Set();
  return rows
    .filter((c) => { if (c.room === "미배정") return true; const k = `${c.date}|${c.room}`; if (seen.has(k)) return false; seen.add(k); return true; })
    .sort((a, b) => (a.date + a.room).localeCompare(b.date + b.room));
};

async function updateProperty(n, prop, cfg, pms, guestData, now) {
  const out = resolve(ROOT, "site/p", prop.slug, "data.enc");
  const today = kstDate(now);
  const [y, m] = today.split("-").map(Number);
  const fromMs = kstMidnight(y, m - 1, 1), toMs = kstMidnight(y, m + 2, 1) - 1;
  const fromKey = kstDate(fromMs), toKey = kstDate(toMs);
  const prev = await readEnc(out, prop.key);

  let fresh, freshStats, defaultCheckOut, rooms, arr = null, cut;
  if (prop.source === "pms") {
    // 지난 달 1일~다음 달 말일을 매번 새로 받는다. 일찍 나간 예약을 위해 7일, 걸쳐 있는 숙박을 위해 60일 앞부터.
    const acc = await pms.accommodation(prop.id);
    defaultCheckOut = acc.defaultCheckOut || "11:00";
    rooms = (acc.rooms || []).map((r) => ({ name: r.name, type: r.roomType?.name || "" }))
      .sort((a, b) => a.name.localeCompare(b.name, "ko", { numeric: true }));
    const byExpire = await pms.reservations(prop.id, "useExpireAt", fromMs - 7 * DAY, toMs);
    const byStart = await pms.reservations(prop.id, "intendedUseStartAt", fromMs - 60 * DAY, toMs, { includeCancelled: true });
    fresh = dedupe(pmsCheckouts(byExpire, defaultCheckOut)).filter((c) => c.date >= fromKey && c.date <= toKey);
    freshStats = pmsDailyStats(byStart, fresh, fromKey, toKey, today);
    cut = fromKey;
  } else {
    // OTA 캘린더는 지난 예약을 금방 지우므로 오늘 이후만 새로 받고 지난 날은 기존 기록을 둔다.
    const { stays, problems } = await icalStays(prop);
    if (problems.length && prev) throw new Error(`일부 캘린더를 받지 못해 기존 데이터를 유지합니다 (${problems.join(", ")})`);
    defaultCheckOut = prop.defaultCheckOut || "11:00";
    rooms = prop.rooms.map((r) => ({ name: r.name, type: r.type || "" }));
    const all = dedupe(icalCheckouts(stays));
    cut = prev ? today : fromKey;
    fresh = all.filter((c) => c.date >= cut && c.date <= toKey);
    freshStats = icalDailyStats(stays, fresh, cut, toKey);
    const guestList = (guestData?.reservations || []).filter((g) => g.property === prop.slug);
    const arrAll = arrivals(stays, guestList);
    arr = [...(prev?.arrivals || []).filter((a) => a.date < cut), ...arrAll.filter((a) => a.date >= cut && a.date <= toKey)];
  }

  // 안전장치: 결과가 갑자기 비면 기존 데이터를 지우지 않는다.
  const prevAhead = (prev?.checkouts || []).filter((c) => c.date >= today && c.date <= toKey).length;
  if (prevAhead >= 3 && fresh.filter((c) => c.date >= today).length === 0) throw new Error(`결과가 비어 있습니다 (기존 ${prevAhead}건). 기존 데이터를 유지합니다.`);

  const typeOfRoom = Object.fromEntries(rooms.map((r) => [r.name, r.type]));
  const kept = (prev?.checkouts || []).filter((c) => c.date < cut)
    .map((c) => (prop.source === "ical" && c.room in typeOfRoom ? { ...c, type: typeOfRoom[c.room] } : c));
  const keptStats = Object.fromEntries(Object.entries(prev?.dailyStats || {}).filter(([k]) => k < cut));

  const result = {
    property: prop.name,
    source: prop.source === "ical" ? "ical" : "pms",
    sourceLabel: prop.sourceLabel || "예약 시스템",
    updatedAt: new Date(now).toISOString(),
    defaultCheckOut,
    busy: prop.busy,
    typeOrder: prop.typeOrder || [],
    alertRooms: prop.alertRooms || [],
    memoCsv: prop.memoCsv || null,
    coverage: { from: kept[0] && kept[0].date < fromKey ? kept[0].date : fromKey, to: toKey },
    rooms,
    checkouts: [...kept, ...fresh],
    dailyStats: { ...keptStats, ...freshStats },
  };
  if (arr) { result.arrivals = arr; result.guestsUpdatedAt = guestData?.updatedAt || null; }

  // 30분마다 갱신하므로 내용이 그대로면 data.enc를 다시 쓰지 않는다 (암호화 결과가 매번 달라 커밋이 쌓인다).
  // 마지막 확인 시각은 checked.json에 남긴다. 이 파일은 저장소에 올리지 않고 페이지 배포에만 들어간다.
  const same = prev && JSON.stringify({ ...prev, updatedAt: null }) === JSON.stringify({ ...result, updatedAt: null });
  await mkdir(dirname(out), { recursive: true });
  if (!same) await writeFile(out, await encryptJson(result, prop.key));
  await writeFile(resolve(dirname(out), "checked.json"), JSON.stringify({ at: result.updatedAt }));
  // 로그는 공개되므로 숙소 이름·객실은 찍지 않는다.
  const todayCount = fresh.filter((c) => c.date === today).length;
  const known = arr ? ` · 입실 인원 확인 ${arr.filter((a) => a.date >= today && a.guests != null).length}/${arr.filter((a) => a.date >= today).length}건` : "";
  console.log(`[숙소 ${n}] ${kstTime(now)} KST ${same ? "확인(변경 없음)" : "갱신"} · 오늘 퇴실 ${todayCount}건 · 앞으로 퇴실 ${fresh.filter((c) => c.date >= today).length}건${known}`);
}

async function main() {
  const now = Date.now();
  let cfg;
  try { cfg = JSON.parse(process.env.CONFIG || ""); } catch { throw new Error("CONFIG 비밀값이 없거나 JSON 형식이 아닙니다."); }
  const pms = cfg.pmsApi ? pmsClient(cfg.pmsApi) : null;
  const guestData = cfg.guestsKey ? await readEnc(resolve(ROOT, "guests.enc"), cfg.guestsKey) : null;
  let failed = 0;
  for (const [i, prop] of cfg.properties.entries()) {
    // 한 숙소가 실패해도 나머지는 갱신하고, 마지막에 실패로 끝내 알림 메일을 받는다.
    try { await updateProperty(i + 1, prop, cfg, pms, guestData, now); }
    catch (e) { failed++; console.error(`[숙소 ${i + 1}] ${e.message || e}`); }
  }
  if (failed) process.exit(1);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
  main().catch((e) => { console.error(e.message || e); process.exit(1); });
}
