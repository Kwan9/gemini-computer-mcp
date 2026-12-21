// Telegram Bot API tools, exposed only on the /telegram MCP endpoint.
// Tokens come from environment variables only (TELEGRAM_BOT_TOKEN for the
// default bot, TELEGRAM_BOT_TOKEN_<NAME> for named bots) and are never
// logged, returned, or stored in config.
import fs from 'node:fs';
import path from 'node:path';
import { LOG_DIR } from './config.js';

const OFFSET_FILE = path.join(LOG_DIR, 'telegram-offset.json');
let lastPollAt = null;

function tokenFor(bot) {
  if (bot) {
    const named = process.env['TELEGRAM_BOT_TOKEN_' + String(bot).toUpperCase()];
    if (named) return named;
  }
  return process.env.TELEGRAM_BOT_TOKEN;
}

export function telegramConfigured() {
  return Object.keys(process.env).some((k) => k.startsWith('TELEGRAM_BOT_TOKEN') && process.env[k]);
}

export function telegramStatus() {
  return { configured: telegramConfigured(), lastPollAt };
}

async function tg(bot, method, params = {}) {
  const token = tokenFor(bot);
  if (!token) throw new Error('telegram token not set for bot ' + (bot || 'default'));
  let lastError;
  for (let attempt = 0; attempt < 3; attempt += 1) {
    try {
      const response = await fetch(`https://api.telegram.org/bot${token}/${method}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(params),
        signal: AbortSignal.timeout((params.timeout ? params.timeout * 1000 : 0) + 20000),
      });
      const json = await response.json();
      if (json.ok) return json.result;
      const retryAfter = json.parameters && json.parameters.retry_after;
      if (response.status === 429 && retryAfter) {
        await new Promise((resolve) => setTimeout(resolve, Math.min(retryAfter, 30) * 1000));
        continue;
      }
      throw new Error(json.description || 'telegram error');
    } catch (err) {
      lastError = err;
      if (attempt < 2) await new Promise((resolve) => setTimeout(resolve, 1000 * (attempt + 1)));
    }
  }
  throw lastError;
}

function readOffsets() {
  try {
    const parsed = JSON.parse(fs.readFileSync(OFFSET_FILE, 'utf8'));
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}

function writeOffsets(offsets) {
  fs.mkdirSync(LOG_DIR, { recursive: true });
  fs.writeFileSync(OFFSET_FILE, JSON.stringify(offsets, null, 2), 'utf8');
}

const botProp = { bot: { type: 'string', description: 'Bot name, uses TELEGRAM_BOT_TOKEN_<NAME>; omit for default' } };

function textResult(value) {
  return { text: JSON.stringify(value, null, 2), isError: false };
}

export const telegramTools = [
  {
    name: 'telegram_list_bots',
    title: 'List configured Telegram bots',
    description: 'List configured Telegram bot names (default plus named bots). Never returns tokens.',
    inputSchema: { type: 'object', properties: {} },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    async run() {
      return textResult(Object.keys(process.env)
        .filter((k) => k.startsWith('TELEGRAM_BOT_TOKEN') && process.env[k])
        .map((k) => (k === 'TELEGRAM_BOT_TOKEN' ? 'default' : k.replace('TELEGRAM_BOT_TOKEN_', '').toLowerCase())));
    },
  },
  {
    name: 'telegram_get_me',
    title: 'Get Telegram bot info',
    description: 'Get bot info via Telegram getMe.',
    inputSchema: { type: 'object', properties: { ...botProp } },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    async run(args) { return textResult(await tg(args.bot, 'getMe')); },
  },
  {
    name: 'telegram_send_message',
    title: 'Send Telegram message',
    description: 'Send a message to a Telegram chat. Returns the sent message including message_id.',
    inputSchema: {
      type: 'object',
      properties: { ...botProp, chat_id: { type: ['string', 'number'] }, text: { type: 'string' } },
      required: ['chat_id', 'text'],
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    async run(args) {
      if (!args.chat_id || typeof args.text !== 'string' || !args.text) throw new Error('chat_id and text are required');
      return textResult(await tg(args.bot, 'sendMessage', { chat_id: args.chat_id, text: args.text }));
    },
  },
  {
    name: 'telegram_get_updates',
    title: 'Get Telegram updates',
    description: 'Get recent updates. When offset is omitted, the persisted per-bot offset is used and advanced, so updates are not delivered twice across restarts.',
    inputSchema: {
      type: 'object',
      properties: { ...botProp, offset: { type: 'number' }, limit: { type: 'number' }, timeout: { type: 'number', description: 'Long-poll seconds 0-50 (default 0)' } },
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    async run(args) {
      const key = String(args.bot || 'default').toLowerCase();
      const offsets = readOffsets();
      const offset = typeof args.offset === 'number' ? args.offset : offsets[key];
      const pollTimeout = Math.max(0, Math.min(50, Number(args.timeout) || 0));
      const updates = await tg(args.bot, 'getUpdates', { offset, limit: args.limit || 20, timeout: pollTimeout });
      lastPollAt = new Date().toISOString();
      if (Array.isArray(updates) && updates.length) {
        offsets[key] = Math.max(...updates.map((u) => u.update_id)) + 1;
        writeOffsets(offsets);
      }
      return textResult(updates);
    },
  },
  {
    name: 'telegram_get_chat',
    title: 'Get Telegram chat info',
    description: 'Get chat info via Telegram getChat.',
    inputSchema: {
      type: 'object',
      properties: { ...botProp, chat_id: { type: ['string', 'number'] } },
      required: ['chat_id'],
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    async run(args) { return textResult(await tg(args.bot, 'getChat', { chat_id: args.chat_id })); },
  },
];

export function findTelegramTool(name) {
  return telegramTools.find((tool) => tool.name === name) || null;
}
