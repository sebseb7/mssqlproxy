require("dotenv").config();
const net = require("net");
const fs = require("fs");
const path = require("path");

// ─── Config ──────────────────────────────────────────────────────────────────

const config = {
  upstream: {
    host: process.env.MSSQL_HOST || "localhost",
    port: parseInt(process.env.MSSQL_PORT || "1433", 10),
  },
  creds: {
    user: process.env.MSSQL_USER || "",
    password: process.env.MSSQL_PASSWORD || "",
    database: process.env.MSSQL_DATABASE || "",
  },
  port: parseInt(process.env.PORT || "1433", 10),
  logFile: process.env.LOG_FILE || "queries.log",
};

// ─── Logging ─────────────────────────────────────────────────────────────────

let connSeq = 0;

function log(level, connId, msg, extra) {
  const ts = new Date().toISOString();
  const tag = connId != null ? `[${level}] #${connId}` : `[${level}]`;
  const tail = extra !== undefined ? " " + JSON.stringify(extra) : "";
  const line = `${ts} ${tag} ${msg}${tail}`;
  if (level === "ERROR") console.error(line);
  else console.log(line);
}

// ─── Query log ───────────────────────────────────────────────────────────────

const queryLogPath = path.resolve(config.logFile);

function logQuery(connId, kind, text) {
  const ts = new Date().toISOString();
  const normalized = text.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  try {
    fs.appendFileSync(
      queryLogPath,
      `--- ${ts} #${connId} [${kind}] ---\n${normalized}\n\n`
    );
  } catch (err) {
    log("ERROR", connId, `Failed writing query log: ${err.message}`);
  }
  log("INFO", connId, `${kind}: ${text.length > 200 ? text.slice(0, 200) + "…" : text}`);
}

// ─── TDS constants ───────────────────────────────────────────────────────────

const TDS_HDR = 8;

const TYPE = {
  SQL_BATCH: 0x01,
  RPC: 0x03,
  TABULAR_RESULT: 0x04,
  LOGIN7: 0x10,
  SSPI_MSG: 0x11,
  PRELOGIN: 0x12,
};

const PRELOGIN_TOK = { VERSION: 0x00, ENCRYPTION: 0x01, TERMINATOR: 0xff };
const ENC = { OFF: 0x00, ON: 0x01, NOT_SUP: 0x02, REQ: 0x03 };
const ENC_NAME = { 0: "OFF", 1: "ON", 2: "NOT_SUP", 3: "REQ" };

// Login7 body layout — all offsets relative to start of body (after TDS header)
const L7 = {
  LENGTH: 0,
  OPTION_FLAGS2: 25,
  OFS_HOSTNAME: 36,
  OFS_USERNAME: 40,
  OFS_PASSWORD: 44,
  OFS_APPNAME: 48,
  OFS_SERVERNAME: 52,
  OFS_EXTENSION: 56,
  OFS_CLTINTNAME: 60,
  OFS_LANGUAGE: 64,
  OFS_DATABASE: 68,
  CLIENT_ID: 72, // 6 bytes
  OFS_SSPI: 78,
  OFS_ATCHDBFILE: 82,
  OFS_CHANGEPASSWORD: 86,
  SSPI_LONG: 90,
  FIXED: 94,
};

// Field descriptors in wire order — true = char-counted (UTF-16LE), false = byte-counted
const L7_FIELDS = [
  { name: "HostName",       ofs: L7.OFS_HOSTNAME,       chars: true },
  { name: "UserName",       ofs: L7.OFS_USERNAME,        chars: true },
  { name: "Password",       ofs: L7.OFS_PASSWORD,        chars: true },
  { name: "AppName",        ofs: L7.OFS_APPNAME,         chars: true },
  { name: "ServerName",     ofs: L7.OFS_SERVERNAME,      chars: true },
  { name: "Extension",      ofs: L7.OFS_EXTENSION,       chars: false },
  { name: "CltIntName",     ofs: L7.OFS_CLTINTNAME,      chars: true },
  { name: "Language",       ofs: L7.OFS_LANGUAGE,         chars: true },
  { name: "Database",       ofs: L7.OFS_DATABASE,         chars: true },
  // ClientID is inline (6 bytes at fixed offset 72), not an offset/length pair
  { name: "SSPI",           ofs: L7.OFS_SSPI,            chars: false },
  { name: "AtchDBFile",     ofs: L7.OFS_ATCHDBFILE,      chars: true },
  { name: "ChangePassword", ofs: L7.OFS_CHANGEPASSWORD,  chars: true },
];

const FEATURE_NAME = {
  0x01: "SESSIONRECOVERY",
  0x02: "FEDAUTH",
  0x04: "COLUMNENCRYPTION",
  0x05: "GLOBALTRANSACTIONS",
  0x08: "AZURESQLSUPPORT",
  0x09: "DATACLASSIFICATION",
  0x0a: "UTF8_SUPPORT",
  0x0b: "AZURESQLDNSCACHING",
  0x0d: "JSONSUPPORT",
  0x0e: "VECTORSUPPORT",
  0x0f: "ENHANCEDROUTINGSUPPORT",
  0x10: "USERAGENT",
};

// ─── TDS helpers ─────────────────────────────────────────────────────────────

function obfuscatePassword(plain) {
  const buf = Buffer.from(plain, "utf16le");
  for (let i = 0; i < buf.length; i++) {
    const b = buf[i];
    buf[i] = (((b >> 4) & 0x0f) | ((b & 0x0f) << 4)) ^ 0xa5;
  }
  return buf;
}

function preloginEncryption(packet) {
  const body = packet.subarray(TDS_HDR);
  for (let p = 0; p < body.length; ) {
    const tok = body[p];
    if (tok === PRELOGIN_TOK.TERMINATOR) break;
    const ofs = body.readUInt16BE(p + 1);
    const len = body.readUInt16BE(p + 3);
    if (tok === PRELOGIN_TOK.ENCRYPTION && len >= 1) return body[ofs];
    p += 5;
  }
  return null;
}

function setPreloginEncryption(packet, value) {
  const out = Buffer.from(packet);
  const body = out.subarray(TDS_HDR);
  for (let p = 0; p < body.length; ) {
    const tok = body[p];
    if (tok === PRELOGIN_TOK.TERMINATOR) break;
    const ofs = body.readUInt16BE(p + 1);
    const len = body.readUInt16BE(p + 3);
    if (tok === PRELOGIN_TOK.ENCRYPTION && len >= 1) {
      body[ofs] = value;
      return out;
    }
    p += 5;
  }
  return out;
}

const TOKEN_NAME = {
  0xAA: "ERROR", 0xAB: "INFO", 0xAD: "LOGINACK", 0xAE: "FEATUREEXTACK",
  0xE3: "ENVCHANGE", 0xE5: "EED", 0xFD: "DONE", 0xFE: "DONEPROC", 0xFF: "DONEINPROC",
};

const ENVCHANGE_TYPE = {
  1: "Database", 2: "Language", 3: "CharSet", 4: "PacketSize",
  5: "SortID", 6: "SortFlags", 7: "Collation", 8: "BeginTxn",
  9: "CommitTxn", 10: "RollbackTxn", 13: "CurDB", 15: "UTF8",
  18: "ResetConn", 20: "Routing",
};

function dumpLoginResponse(chunk, connId) {
  const body = chunk.subarray(TDS_HDR);
  let pos = 0;
  const tokens = [];
  while (pos < body.length) {
    const tok = body[pos];
    const name = TOKEN_NAME[tok] || `0x${tok.toString(16)}`;
    if (tok === 0xFD || tok === 0xFE || tok === 0xFF) {
      if (pos + 13 > body.length) break;
      const status = body.readUInt16LE(pos + 1);
      tokens.push(`${name}(status=0x${status.toString(16)})`);
      pos += 13;
    } else if (tok >= 0x80) {
      if (pos + 3 > body.length) break;
      const len = body.readUInt16LE(pos + 1);
      let detail = "";
      if (tok === 0xE3 && len >= 1) {
        const envType = body[pos + 3];
        detail = `(${ENVCHANGE_TYPE[envType] || envType})`;
      } else if (tok === 0xAD && len >= 10) {
        const iface = body[pos + 3];
        const ver = body.readUInt32BE(pos + 4);
        const nameLen = body[pos + 8];
        const progName = nameLen > 0 ? body.subarray(pos + 9, pos + 9 + nameLen * 2).toString("utf16le") : "";
        detail = `(iface=${iface} ver=0x${ver.toString(16)} prog="${progName}")`;
      } else if (tok === 0xAA) {
        const errNum = body.readInt32LE(pos + 3);
        detail = `(errno=${errNum})`;
      }
      tokens.push(`${name}${detail}[${len}B]`);
      pos += 3 + len;
    } else {
      tokens.push(`unknown(0x${tok.toString(16)}) @${pos}`);
      break;
    }
  }
  log("INFO", connId, `Login response tokens: ${tokens.join(" → ")}`);
}

function extractSqlBatch(pkt) {
  const body = pkt.subarray(TDS_HDR);
  if (body.length < 4) return null;
  const allHeadersLen = body.readUInt32LE(0);
  if (allHeadersLen >= body.length) return null;
  return body.subarray(allHeadersLen).toString("utf16le");
}

function quoteSqlString(text, unicode = true) {
  return `${unicode ? "N" : ""}'${text.replace(/'/g, "''")}'`;
}

function decodeRpcTextValue(type, data) {
  if (type === 0xE7 || type === 0xEF) return data.toString("utf16le");
  if (type === 0xA7 || type === 0xAF) return data.toString("utf8");
  return null;
}

function readUIntLEAny(buf) {
  let n = 0;
  for (let i = 0; i < buf.length; i++) n += buf[i] * (2 ** (8 * i));
  return n;
}

function readIntLEAny(buf) {
  if (buf.length === 0) return 0;
  const unsigned = BigInt(`0x${Buffer.from(buf).reverse().toString("hex")}`);
  const bits = BigInt(buf.length * 8);
  const signBit = 1n << (bits - 1n);
  const full = 1n << bits;
  const signed = (unsigned & signBit) !== 0n ? unsigned - full : unsigned;
  const num = Number(signed);
  return Number.isSafeInteger(num) ? num : signed.toString();
}

function formatGuid(buf) {
  if (buf.length !== 16) return `0x${buf.toString("hex")}`;
  const a = buf.readUInt32LE(0).toString(16).padStart(8, "0");
  const b = buf.readUInt16LE(4).toString(16).padStart(4, "0");
  const c = buf.readUInt16LE(6).toString(16).padStart(4, "0");
  const d = buf.subarray(8, 10).toString("hex");
  const e = buf.subarray(10, 16).toString("hex");
  return `'${a}-${b}-${c}-${d}-${e}'`;
}

function readRpcVarData(body, pos, prefixBytes) {
  if (prefixBytes === 0) return { nextPos: pos, data: Buffer.alloc(0), isNull: false };
  if (prefixBytes === 8) {
    if (pos + 8 > body.length) return null;
    const totalLen = body.readBigUInt64LE(pos);
    pos += 8;
    if (totalLen === 0xffffffffffffffffn) return { nextPos: pos, data: null, isNull: true };
    const chunks = [];
    while (pos + 4 <= body.length) {
      const chunkLen = body.readUInt32LE(pos);
      pos += 4;
      if (chunkLen === 0) break;
      if (pos + chunkLen > body.length) return null;
      chunks.push(body.subarray(pos, pos + chunkLen));
      pos += chunkLen;
    }
    return { nextPos: pos, data: Buffer.concat(chunks), isNull: false };
  }

  if (pos + prefixBytes > body.length) return null;
  const len = prefixBytes === 1 ? body[pos] : prefixBytes === 2 ? body.readUInt16LE(pos) : body.readUInt32LE(pos);
  pos += prefixBytes;
  const nullLen = prefixBytes === 1 ? 0xff : prefixBytes === 2 ? 0xffff : 0xffffffff;
  if (len === nullLen) return { nextPos: pos, data: null, isNull: true };
  if (pos + len > body.length) return null;
  return { nextPos: pos + len, data: body.subarray(pos, pos + len), isNull: false };
}

function parseRpcParam(body, pos, index) {
  if (pos >= body.length) return null;
  const nameLen = body[pos];
  pos += 1;
  if (pos + nameLen * 2 + 2 > body.length) return null;
  const rawName = nameLen > 0 ? body.subarray(pos, pos + nameLen * 2).toString("utf16le") : `p${index}`;
  const name = rawName.startsWith("@") ? rawName : `@${rawName}`;
  pos += nameLen * 2;

  pos += 1; // status flags
  if (pos >= body.length) return null;
  const type = body[pos];
  pos += 1;

  const meta = { type, prefixBytes: 0, kind: "unknown", scale: 0 };
  switch (type) {
    case 0x30: meta.kind = "int"; meta.fixedLen = 1; break;
    case 0x32: meta.kind = "bit"; meta.fixedLen = 1; break;
    case 0x34: meta.kind = "int"; meta.fixedLen = 2; break;
    case 0x38: meta.kind = "int"; meta.fixedLen = 4; break;
    case 0x7f: meta.kind = "int"; meta.fixedLen = 8; break;
    case 0x3b: meta.kind = "float"; meta.fixedLen = 4; break;
    case 0x3e: meta.kind = "float"; meta.fixedLen = 8; break;
    case 0x26:
    case 0x68:
    case 0x6d:
    case 0x6e:
    case 0x6f:
    case 0x24:
      if (pos + 1 > body.length) return null;
      meta.maxLen = body[pos];
      pos += 1;
      meta.prefixBytes = 1;
      meta.kind = type === 0x26 ? "int"
        : type === 0x68 ? "bit"
        : type === 0x6d ? "float"
        : type === 0x24 ? "guid"
        : "binary";
      break;
    case 0x6a:
    case 0x6c:
      if (pos + 3 > body.length) return null;
      meta.maxLen = body[pos];
      meta.precision = body[pos + 1];
      meta.scale = body[pos + 2];
      pos += 3;
      meta.prefixBytes = 1;
      meta.kind = "decimal";
      break;
    case 0xa5:
    case 0xad:
      if (pos + 2 > body.length) return null;
      meta.maxLen = body.readUInt16LE(pos);
      pos += 2;
      meta.prefixBytes = 2;
      meta.kind = "binary";
      break;
    case 0xa7:
    case 0xaf:
      if (pos + 7 > body.length) return null;
      meta.maxLen = body.readUInt16LE(pos);
      pos += 2;
      pos += 5;
      meta.prefixBytes = 2;
      meta.kind = "text";
      meta.unicode = false;
      break;
    case 0xe7:
    case 0xef:
      if (pos + 7 > body.length) return null;
      meta.maxLen = body.readUInt16LE(pos);
      pos += 2;
      pos += 5;
      meta.prefixBytes = meta.maxLen === 0xffff ? 8 : 2;
      meta.kind = "text";
      meta.unicode = true;
      break;
    case 0x28:
    case 0x29:
    case 0x2a:
    case 0x2b:
      if (pos + 1 > body.length) return null;
      meta.scale = body[pos];
      pos += 1;
      meta.prefixBytes = 1;
      meta.kind = "binary";
      break;
    default:
      meta.kind = "unknown";
      meta.prefixBytes = 1;
      break;
  }

  let value = "?";
  if (meta.fixedLen) {
    if (pos + meta.fixedLen > body.length) return null;
    const data = body.subarray(pos, pos + meta.fixedLen);
    pos += meta.fixedLen;
    if (meta.kind === "int") value = String(readIntLEAny(data));
    else if (meta.kind === "bit") value = data[0] ? "1" : "0";
    else if (meta.kind === "float") value = String(meta.fixedLen === 4 ? data.readFloatLE(0) : data.readDoubleLE(0));
    else value = `0x${data.toString("hex")}`;
  } else {
    const dataInfo = readRpcVarData(body, pos, meta.prefixBytes);
    if (!dataInfo) return null;
    pos = dataInfo.nextPos;
    if (dataInfo.isNull) {
      value = "NULL";
    } else {
      const data = dataInfo.data || Buffer.alloc(0);
      if (meta.kind === "text") {
        value = quoteSqlString(meta.unicode ? data.toString("utf16le") : data.toString("utf8"), meta.unicode);
      } else if (meta.kind === "int") {
        value = String(readIntLEAny(data));
      } else if (meta.kind === "bit") {
        value = data.length > 0 && data[0] ? "1" : "0";
      } else if (meta.kind === "float") {
        value = data.length === 4 ? String(data.readFloatLE(0)) : data.length === 8 ? String(data.readDoubleLE(0)) : `0x${data.toString("hex")}`;
      } else if (meta.kind === "guid") {
        value = formatGuid(data);
      } else if (meta.kind === "decimal" && data.length >= 1) {
        const sign = data[0] === 0 ? "-" : "";
        const raw = BigInt(`0x${Buffer.from(data.subarray(1)).reverse().toString("hex") || "0"}`);
        const scale = BigInt(meta.scale || 0);
        const div = 10n ** scale;
        const intPart = raw / div;
        const fracPart = scale > 0n ? `.${(raw % div).toString().padStart(Number(scale), "0")}` : "";
        value = `${sign}${intPart}${fracPart}`;
      } else {
        value = `0x${data.toString("hex")}`;
      }
    }
  }

  return { nextPos: pos, rendered: `${name}=${value}` };
}

function extractFirstRpcTextParam(body, pos) {
  if (pos + 2 > body.length) return null;

  const nameLen = body[pos];
  pos += 1;
  if (pos + nameLen * 2 + 2 > body.length) return null;
  pos += nameLen * 2;

  pos += 1; // status flags
  const type = body[pos];
  pos += 1;

  if (type !== 0xE7 && type !== 0xEF && type !== 0xA7 && type !== 0xAF) return null;
  if (pos + 2 + 5 > body.length) return null;

  const declaredMaxLen = body.readUInt16LE(pos);
  pos += 2;
  pos += 5; // collation

  if (declaredMaxLen === 0xffff) {
    if (pos + 8 > body.length) return null;
    const totalLen = body.readBigUInt64LE(pos);
    pos += 8;
    if (totalLen === 0xffffffffffffffffn) return null;

    const chunks = [];
    while (pos + 4 <= body.length) {
      const chunkLen = body.readUInt32LE(pos);
      pos += 4;
      if (chunkLen === 0) break;
      if (pos + chunkLen > body.length) return null;
      chunks.push(body.subarray(pos, pos + chunkLen));
      pos += chunkLen;
    }
    return chunks.length > 0 ? decodeRpcTextValue(type, Buffer.concat(chunks)) : null;
  }

  if (pos + 2 > body.length) return null;
  const valueLen = body.readUInt16LE(pos);
  pos += 2;
  if (valueLen === 0xffff || pos + valueLen > body.length) return null;
  return decodeRpcTextValue(type, body.subarray(pos, pos + valueLen));
}

function extractRpc(pkt) {
  const body = pkt.subarray(TDS_HDR);
  if (body.length < 4) return null;
  const allHeadersLen = body.readUInt32LE(0);
  let pos = allHeadersLen;
  if (pos + 2 > body.length) return null;
  const nameLen = body.readUInt16LE(pos);
  pos += 2;
  let procName = null;
  if (nameLen === 0xffff) {
    if (pos + 2 > body.length) return null;
    const procId = body.readUInt16LE(pos);
    pos += 2;
    const builtins = { 1: "sp_cursor", 2: "sp_cursoropen", 3: "sp_cursorprepare",
      4: "sp_cursorexecute", 5: "sp_cursorprepexec", 6: "sp_cursorunprepare",
      7: "sp_cursorfetch", 8: "sp_cursoroption", 9: "sp_cursorclose",
      10: "sp_executesql", 11: "sp_prepare", 12: "sp_execute",
      13: "sp_prepexec", 14: "sp_prepexecrpc", 15: "sp_unprepare" };
    procName = builtins[procId] || `proc_id=${procId}`;
  } else if (nameLen > 0 && pos + nameLen * 2 <= body.length) {
    procName = body.subarray(pos, pos + nameLen * 2).toString("utf16le");
    pos += nameLen * 2;
  }
  if (!procName) return null;
  if (pos + 2 > body.length) return procName;

  pos += 2; // option flags

  if (procName === "sp_executesql") {
    const sql = extractFirstRpcTextParam(body, pos);
    if (sql) return sql;
  }

  const params = [];
  let idx = 1;
  while (pos < body.length) {
    const parsed = parseRpcParam(body, pos, idx);
    if (!parsed) break;
    params.push(parsed.rendered);
    if (parsed.nextPos <= pos) break;
    pos = parsed.nextPos;
    idx += 1;
  }

  if (params.length > 0) return `EXEC ${procName} ${params.join(", ")}`;

  return procName;
}

function parseFeatureExt(featureExt) {
  const features = [];
  for (let pos = 0; pos < featureExt.length; ) {
    const featureId = featureExt[pos];
    if (featureId === 0xff) break;
    if (pos + 5 > featureExt.length) {
      features.push({ id: featureId, name: FEATURE_NAME[featureId] || `0x${featureId.toString(16)}`, invalid: true });
      break;
    }
    const dataLen = featureExt.readUInt32LE(pos + 1);
    const dataStart = pos + 5;
    const dataEnd = dataStart + dataLen;
    if (dataEnd > featureExt.length) {
      features.push({ id: featureId, name: FEATURE_NAME[featureId] || `0x${featureId.toString(16)}`, invalid: true });
      break;
    }
    features.push({
      id: featureId,
      name: FEATURE_NAME[featureId] || `0x${featureId.toString(16)}`,
      dataLen,
    });
    pos = dataEnd;
  }
  return features;
}

function hexPreview(buf, max = 32) {
  return buf.subarray(0, Math.min(buf.length, max)).toString("hex");
}

function logTdsPacket(connId, pkt) {
  const type = pkt[0];
  if (type === TYPE.SQL_BATCH) {
    const sql = extractSqlBatch(pkt);
    if (sql) logQuery(connId, "SQL", sql);
  } else if (type === TYPE.RPC) {
    const proc = extractRpc(pkt);
    if (proc) logQuery(connId, "RPC", proc);
  }
}

function drainTdsPackets(connId, buf) {
  let work = buf;
  while (work.length >= TDS_HDR) {
    const pktLen = work.readUInt16BE(2);
    if (pktLen < TDS_HDR || work.length < pktLen) break;
    const pkt = Buffer.from(work.subarray(0, pktLen));
    work = work.subarray(pktLen);
    logTdsPacket(connId, pkt);
  }
  return work;
}

function inspectTransparentClientChunk(connId, chunk, state) {
  state.buf = Buffer.concat([state.buf, chunk]);

  while (state.buf.length > 0) {
    if (state.buf[0] !== 0x53) {
      state.plainTdsBuf = Buffer.concat([state.plainTdsBuf, state.buf]);
      state.buf = Buffer.alloc(0);
      state.plainTdsBuf = drainTdsPackets(connId, state.plainTdsBuf);
      return;
    }

    if (state.buf.length < 16) return;

    const smpLen = state.buf.readUInt32LE(4);
    if (smpLen < 16) {
      log("ERROR", connId, `Invalid SMP frame length ${smpLen} hex=${hexPreview(state.buf, 32)}`);
      state.buf = Buffer.alloc(0);
      return;
    }
    if (state.buf.length < smpLen) return;

    const sessionId = state.buf.readUInt16LE(2);
    const payload = Buffer.from(state.buf.subarray(16, smpLen));
    state.buf = state.buf.subarray(smpLen);

    if (payload.length === 0) continue;

    const key = String(sessionId);
    const sessionBuf = Buffer.concat([state.sessionTds.get(key) || Buffer.alloc(0), payload]);
    state.sessionTds.set(key, drainTdsPackets(connId, sessionBuf));
  }
}

function rewriteLogin7(tdsPacket, creds, connId) {
  const body = tdsPacket.subarray(TDS_HDR);
  if (body.length < L7.FIXED) {
    log("ERROR", connId, "Login7 too short, forwarding unchanged");
    return tdsPacket;
  }

  const fixed = Buffer.from(body.subarray(0, L7.FIXED));
  const hasFeatureExt = (fixed[27] & 0x10) !== 0; // OptionFlags3 bit 4

  // Read original username/db for logging
  const origUserOfs = body.readUInt16LE(L7.OFS_USERNAME);
  const origUserLen = body.readUInt16LE(L7.OFS_USERNAME + 2);
  const origUser =
    origUserLen > 0
      ? body.subarray(origUserOfs, origUserOfs + origUserLen * 2).toString("utf16le")
      : "(empty)";

  const origDbOfs = body.readUInt16LE(L7.OFS_DATABASE);
  const origDbLen = body.readUInt16LE(L7.OFS_DATABASE + 2);
  const origDb =
    origDbLen > 0
      ? body.subarray(origDbOfs, origDbOfs + origDbLen * 2).toString("utf16le")
      : "";

  // Force SQL authentication (clear integrated-security bit).
  fixed[L7.OPTION_FLAGS2] &= ~0x80;

  // Extract every variable field from the original packet
  const fieldData = {};
  for (const f of L7_FIELDS) {
    const o = body.readUInt16LE(f.ofs);
    const l = body.readUInt16LE(f.ofs + 2);
    const byteLen = f.chars ? l * 2 : l;
    fieldData[f.name] = l > 0 ? Buffer.from(body.subarray(o, o + byteLen)) : Buffer.alloc(0);
  }

  // Replace credentials
  fieldData.UserName = Buffer.from(creds.user, "utf16le");
  fieldData.Password = obfuscatePassword(creds.password);
  const targetDb = origDb || creds.database;
  if (targetDb) fieldData.Database = Buffer.from(targetDb, "utf16le");
  fieldData.SSPI = Buffer.alloc(0);

  let featureExt = Buffer.alloc(0);
  if (hasFeatureExt) {
    const extOfs = body.readUInt16LE(L7.OFS_EXTENSION);
    const extLen = body.readUInt16LE(L7.OFS_EXTENSION + 2);
    if (extLen >= 4 && extOfs >= L7.FIXED && extOfs + extLen <= body.length) {
      fieldData.Extension = Buffer.from(body.subarray(extOfs, extOfs + extLen));
      const featureExtOfs = fieldData.Extension.readUInt32LE(0);
      if (featureExtOfs >= L7.FIXED && featureExtOfs < body.length) {
        featureExt = Buffer.from(body.subarray(featureExtOfs));
        const features = parseFeatureExt(featureExt);
        if (features.length > 0) {
          log("INFO", connId, `Login7 feature ext: ${features.map((f) => `${f.name}[${f.dataLen ?? "?"}B${f.invalid ? ",invalid" : ""}]`).join(" → ")}`);
        } else {
          log("INFO", connId, `Login7 feature ext present at ${featureExtOfs} (${featureExt.length}B)`);
        }
      } else {
        log("ERROR", connId, `Login7 feature ext pointer invalid: extOfs=${extOfs} extLen=${extLen} featureExtOfs=${featureExtOfs}`);
        fieldData.Extension = Buffer.alloc(0);
      }
    } else {
      log("ERROR", connId, `Login7 extension block invalid: extOfs=${extOfs} extLen=${extLen}`);
      fieldData.Extension = Buffer.alloc(0);
    }
  }
  if (featureExt.length === 0 || fieldData.Extension.length < 4) {
    fixed[27] &= ~0x10;
    fieldData.Extension = Buffer.alloc(0);
    featureExt = Buffer.alloc(0);
  } else {
    fixed[27] |= 0x10;
  }

  // Rebuild variable section and compute new offsets
  let cursor = L7.FIXED;
  for (const f of L7_FIELDS) {
    const buf = fieldData[f.name];
    fixed.writeUInt16LE(cursor, f.ofs);
    fixed.writeUInt16LE(f.chars ? buf.length / 2 : buf.length, f.ofs + 2);
    cursor += buf.length;
  }
  fixed.writeUInt32LE(0, L7.SSPI_LONG);

  if (featureExt.length > 0 && fieldData.Extension.length >= 4) {
    fieldData.Extension.writeUInt32LE(cursor, 0);
  }

  const varSection = Buffer.concat(L7_FIELDS.map((f) => fieldData[f.name]));
  const newBody = Buffer.concat(featureExt.length > 0 ? [fixed, varSection, featureExt] : [fixed, varSection]);
  newBody.writeUInt32LE(newBody.length, L7.LENGTH);

  const hdr = Buffer.from(tdsPacket.subarray(0, TDS_HDR));
  hdr.writeUInt16BE(TDS_HDR + newBody.length, 2);

  log(
    "INFO",
    connId,
    `Login7 rewritten: user "${origUser}" → "${creds.user}", db "${origDb || "(empty)"}" → "${targetDb || "(empty)"}" (body ${body.length}B → ${newBody.length}B, featureExt=${featureExt.length > 0 ? "preserved" : "none"})`
  );
  return Buffer.concat([hdr, newBody]);
}

// ─── Per-connection state machine ────────────────────────────────────────────

const PHASE = { INIT: 0, PRELOGIN_SENT: 1, AWAITING_LOGIN: 2, DONE: 3 };

function handleConnection(client) {
  const id = ++connSeq;
  const addr = `${client.remoteAddress}:${client.remotePort}`;
  log("INFO", id, `Client connected from ${addr}`);

  client.setNoDelay(true);

  let phase = PHASE.INIT;
  let cBuf = Buffer.alloc(0);
  let sBuf = Buffer.alloc(0);
  let txClient = 0;
  let txServer = 0;
  let loginResponseLogged = false;
  let postLoginTimer = null;
  let transparentPostLogin = false;
  const transparentLogState = {
    buf: Buffer.alloc(0),
    plainTdsBuf: Buffer.alloc(0),
    sessionTds: new Map(),
  };

  const upstream = net.createConnection(config.upstream, () => {
    log("INFO", id, `Upstream connected → ${config.upstream.host}:${config.upstream.port}`);
  });
  upstream.setNoDelay(true);

  upstream.on("error", (err) => {
    log("ERROR", id, `Upstream error: ${err.message}`);
    client.destroy();
  });
  client.on("error", (err) => {
    if (err.code === "ECONNRESET") log("INFO", id, "Client reset connection");
    else log("ERROR", id, `Client error: ${err.message}`);
    upstream.destroy();
  });

  function teardown() {
    log("INFO", id, `Closed (client→${txClient}B  server→${txServer}B)`);
    upstream.destroy();
    client.destroy();
  }
  client.on("close", teardown);
  upstream.on("close", () => client.destroy());

  // ── Client → Server ──────────────────────────────────────────────────────

  client.on("data", (chunk) => {
    txClient += chunk.length;

    if (transparentPostLogin) {
      inspectTransparentClientChunk(id, chunk, transparentLogState);
      upstream.write(chunk);
      return;
    }

    cBuf = Buffer.concat([cBuf, chunk]);

    while (cBuf.length >= TDS_HDR) {
      const pktLen = cBuf.readUInt16BE(2);
      if (pktLen < TDS_HDR) {
        log("ERROR", id, `Invalid client TDS header: type=0x${cBuf[0].toString(16)} status=0x${cBuf[1].toString(16)} len=${pktLen} buf=${cBuf.length} hex=${hexPreview(cBuf, 48)}`);
        break;
      }
      if (cBuf.length < pktLen) {
        if (phase === PHASE.DONE) {
          log("INFO", id, `Partial client packet: type=0x${cBuf[0].toString(16)} need=${pktLen} have=${cBuf.length} hex=${hexPreview(cBuf, 32)}`);
        }
        break;
      }

      const pkt = Buffer.from(cBuf.subarray(0, pktLen));
      cBuf = cBuf.subarray(pktLen);
      const type = pkt[0];

      if (phase !== PHASE.DONE) {
        if (type === TYPE.PRELOGIN) {
          const orig = preloginEncryption(pkt);
          log("INFO", id, `→ Prelogin (encryption=${ENC_NAME[orig] ?? orig}) — forcing NOT_SUP`);
          upstream.write(setPreloginEncryption(pkt, ENC.NOT_SUP));
          phase = PHASE.PRELOGIN_SENT;
        } else if (type === TYPE.LOGIN7) {
          upstream.write(rewriteLogin7(pkt, config.creds, id));
          phase = PHASE.DONE;
          transparentPostLogin = true;
          if (cBuf.length > 0) {
            log("INFO", id, `→ switching to transparent post-login tunnel (${cBuf.length} buffered bytes)`);
            inspectTransparentClientChunk(id, cBuf, transparentLogState);
            upstream.write(cBuf);
            cBuf = Buffer.alloc(0);
          }
          return;
        } else {
          log("INFO", id, `→ pkt type=0x${type.toString(16)} len=${pktLen}`);
          upstream.write(pkt);
        }
      } else {
        logTdsPacket(id, pkt);
        upstream.write(pkt);
      }
    }
  });

  // ── Server → Client ──────────────────────────────────────────────────────

  upstream.on("data", (chunk) => {
    txServer += chunk.length;

    if (phase !== PHASE.PRELOGIN_SENT) {
      if (chunk.length >= TDS_HDR) {
        const srvType = chunk[0];
        const srvStatus = chunk[1];
        const srvPktLen = chunk.readUInt16BE(2);
        const eom = (srvStatus & 0x01) !== 0;
        log("INFO", id, `← server type=0x${srvType.toString(16)} status=0x${srvStatus.toString(16)} tdsLen=${srvPktLen} tcpLen=${chunk.length} EOM=${eom}`);
        if (srvType === TYPE.TABULAR_RESULT && !loginResponseLogged) {
          dumpLoginResponse(chunk, id);
          loginResponseLogged = true;
        }
      }
      const ok = client.write(chunk);
      log("INFO", id, `   client.write(${chunk.length}B) returned ${ok}, writable=${client.writable}, destroyed=${client.destroyed}, bytesWritten=${client.bytesWritten}`);
      if (!loginResponseLogged) {
        // Not yet past login — just forward
      } else if (!postLoginTimer) {
        postLoginTimer = setTimeout(() => {
          log("INFO", id, `   POST-LOGIN CHECK: client writable=${client.writable} destroyed=${client.destroyed} readableFlowing=${client.readableFlowing} pending=${client.pending}`);
          log("INFO", id, `   POST-LOGIN CHECK: upstream writable=${upstream.writable} destroyed=${upstream.destroyed} readableFlowing=${upstream.readableFlowing}`);
          log("INFO", id, `   POST-LOGIN CHECK: txClient=${txClient} txServer=${txServer} cBuf=${cBuf.length}`);
          if (cBuf.length >= TDS_HDR) {
            log(
              "INFO",
              id,
              `   POST-LOGIN BUFFER HEAD: type=0x${cBuf[0].toString(16)} status=0x${cBuf[1].toString(16)} need=${cBuf.readUInt16BE(2)} have=${cBuf.length}`
            );
            log("INFO", id, `   POST-LOGIN BUFFER HEX: ${hexPreview(cBuf, 64)}`);
          }
        }, 3000);
      }
      return;
    }

    sBuf = Buffer.concat([sBuf, chunk]);

    while (sBuf.length >= TDS_HDR) {
      const pktLen = sBuf.readUInt16BE(2);
      if (pktLen < TDS_HDR || sBuf.length < pktLen) break;

      const pkt = Buffer.from(sBuf.subarray(0, pktLen));
      sBuf = sBuf.subarray(pktLen);

      if (pkt[0] === TYPE.TABULAR_RESULT) {
        const enc = preloginEncryption(pkt);
        if (enc === ENC.REQ) {
          log("ERROR", id, "← Server REQUIRES encryption — proxy cannot intercept Login7. Connection will likely fail.");
          client.write(pkt);
        } else {
          log("INFO", id, `← Prelogin response (encryption=${ENC_NAME[enc] ?? enc}) — forcing NOT_SUP`);
          client.write(setPreloginEncryption(pkt, ENC.NOT_SUP));
        }
        phase = PHASE.AWAITING_LOGIN;
      } else {
        client.write(pkt);
      }
    }

    if (phase !== PHASE.PRELOGIN_SENT && sBuf.length > 0) {
      client.write(sBuf);
      sBuf = Buffer.alloc(0);
    }
  });
}

// ─── Start ───────────────────────────────────────────────────────────────────

if (!config.creds.user || !config.creds.password) {
  log("ERROR", null, "MSSQL_USER and MSSQL_PASSWORD must be set in .env");
  process.exit(1);
}

const server = net.createServer(handleConnection);

server.on("error", (err) => {
  if (err.code === "EADDRINUSE") {
    log("ERROR", null, `Port ${config.port} already in use`);
  } else {
    log("ERROR", null, `Server error: ${err.message}`);
  }
  process.exit(1);
});

server.listen(config.port, "0.0.0.0", () => {
  log("INFO", null, "─────────────────────────────────────────────────────");
  log("INFO", null, `TDS proxy listening on 0.0.0.0:${config.port}`);
  log("INFO", null, `Upstream: ${config.upstream.host}:${config.upstream.port}`);
  log("INFO", null, `Injecting: user="${config.creds.user}" db="${config.creds.database}"`);
  log("INFO", null, `Query log: ${path.resolve(config.logFile)}`);
  log("INFO", null, "─────────────────────────────────────────────────────");
});

process.on("SIGINT", () => {
  log("INFO", null, "Shutting down…");
  server.close();
  process.exit(0);
});
process.on("SIGTERM", () => {
  log("INFO", null, "Shutting down…");
  server.close();
  process.exit(0);
});
