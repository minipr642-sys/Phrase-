// bot.js
require('dotenv').config();
const { Telegraf, Markup } = require('telegraf');
const bip39 = require('bip39');
const ed25519 = require('ed25519-hd-key');
const { Keypair } = require('@solana/web3.js');
const bs58 = require('bs58');
const QRCode = require('qrcode');
const CryptoJS = require('crypto-js');
const fs = require('fs');
const path = require('path');

const BOT_TOKEN = process.env.BOT_TOKEN;
if (!BOT_TOKEN) {
  console.error('Please set BOT_TOKEN in .env');
  process.exit(1);
}

const bot = new Telegraf(BOT_TOKEN);

// default derivation path for Solana (commonly used by Phantom/most Solana wallets)
const DEFAULT_PATH = "m/44'/501'/0'/0'";

function deriveKeypairFromMnemonic(mnemonic, passphrase = '', derivationPath = DEFAULT_PATH) {
  // bip39 -> seed (512 bits) -> ed25519-slIP10 derive -> take derived key, use first 32 bytes as seed for ed25519 keypair
  const seed = bip39.mnemonicToSeedSync(mnemonic, passphrase); // Buffer (64 bytes)
  const derived = ed25519.derivePath(derivationPath, seed.toString('hex'));
  const privateKey = derived.key.slice(0, 32);
  const kp = Keypair.fromSeed(privateKey);
  return kp;
}

function generateMnemonic(words = 12) {
  const strength = words === 24 ? 256 : 128; // 12 -> 128 bits, 24 -> 256 bits
  return bip39.generateMnemonic(strength);
}

function addressFromKeypair(keypair) {
  return keypair.publicKey.toBase58();
}

// encrypt a mnemonic for local storage (AES)
function encryptMnemonic(mnemonic, password) {
  return CryptoJS.AES.encrypt(mnemonic, password).toString();
}
function decryptMnemonic(ciphertext, password) {
  const bytes = CryptoJS.AES.decrypt(ciphertext, password);
  return bytes.toString(CryptoJS.enc.Utf8);
}

// handy helper to create inline keyboard for options
function mainMenu() {
  return Markup.inlineKeyboard([
    [Markup.button.callback('🔐 Generate 12-word', 'gen_12')],
    [Markup.button.callback('🔒 Generate 24-word', 'gen_24')],
    [Markup.button.callback('⚙️ Advanced', 'advanced')],
    [Markup.button.callback('ℹ️ Usage / Security', 'info')]
  ]);
}

// entry
bot.start((ctx) => {
  ctx.reply(
    `Welcome! I can generate Solana-compatible seed phrases (BIP39) and derive addresses importable into Phantom/Solflare.\n\n⚠️ Read the security notice!`,
    mainMenu()
  );
});

bot.action('info', (ctx) => {
  ctx.answerCbQuery();
  ctx.reply(
    `Security quick notes:
- Do NOT share your mnemonic with anyone.
- Run this bot locally (Termux) and avoid cloud hosting.
- Use the self-destruct button after copying your seed.
- I provide an "encrypt & save" option to store locally on your device with a password.`
  );
});

bot.action('advanced', (ctx) => {
  ctx.answerCbQuery();
  ctx.reply(
    'Advanced options:',
    Markup.inlineKeyboard([
      [Markup.button.callback('🔢 Derive by index (multiple addresses)', 'adv_index')],
      [Markup.button.callback('🔐 Generate with passphrase', 'adv_passphrase')],
      [Markup.button.callback('💾 Encrypt & save locally', 'adv_save')],
      [Markup.button.callback('⬅️ Back', 'back')]
    ])
  );
});

bot.action('back', (ctx) => {
  ctx.answerCbQuery();
  ctx.editMessageReplyMarkup(undefined).catch(()=>{});
  ctx.reply('Main menu', mainMenu());
});

// generate 12 or 24
bot.action(/gen_(12|24)/, async (ctx) => {
  ctx.answerCbQuery();
  const words = ctx.match[1] === '24' ? 24 : 12;
  const mnemonic = generateMnemonic(words);

  // prepare message and inline buttons: derive address, show QR, self-destruct, save encrypted
  const kp = deriveKeypairFromMnemonic(mnemonic);
  const address = addressFromKeypair(kp);

  const message = `🪙 *${words}-word mnemonic generated*\n\n` +
    `\`\`\`${mnemonic}\`\`\`\n` +
    `Address (default path ${DEFAULT_PATH}):\n\`${address}\`\n\n` +
    `Use the buttons to derive different indices, generate QR, encrypt & save locally, or delete this message.`;

  await ctx.replyWithMarkdown(message, Markup.inlineKeyboard([
    [Markup.button.callback('🔁 Derive different index', `derive_${encodeURIComponent(mnemonic)}`)],
    [Markup.button.callback('🔳 Show QR (mnemonic)', `qr_${encodeURIComponent(mnemonic)}`)],
    [Markup.button.callback('💾 Encrypt & save', `save_${encodeURIComponent(mnemonic)}`)],
    [Markup.button.callback('🗑️ Self-destruct', `deleteMsg_${ctx.message ? ctx.message.message_id : '0'}`)]
  ]));
});

// callback handler for mnemonic-bearing actions: NOTE we encode mnemonic into callback_data using encodeURIComponent
// Derive different index
bot.action(/derive_(.+)/, async (ctx) => {
  ctx.answerCbQuery();
  const mnemonic = decodeURIComponent(ctx.match[1]);
  // ask user for index: since we must not ask clarifying q per system, we'll provide some default index buttons (0..4) and custom
  await ctx.reply(`Choose index to derive (path base: ${DEFAULT_PATH.replace(/\/\d+'?$/, '')})`, Markup.inlineKeyboard([
    [Markup.button.callback('index 0', `derive_idx_${encodeURIComponent(mnemonic)}_0`) , Markup.button.callback('index 1', `derive_idx_${encodeURIComponent(mnemonic)}_1`)],
    [Markup.button.callback('index 2', `derive_idx_${encodeURIComponent(mnemonic)}_2`) , Markup.button.callback('index 3', `derive_idx_${encodeURIComponent(mnemonic)}_3`)],
    [Markup.button.callback('Custom index...', `derive_custom_${encodeURIComponent(mnemonic)}`)]
  ]));
});

bot.action(/derive_idx_(.+)_(\d+)/, async (ctx) => {
  ctx.answerCbQuery();
  const mnemonic = decodeURIComponent(ctx.match[1]);
  const idx = Number(ctx.match[2]);
  // build derivation path with index as last hardened element: m/44'/501'/${idx}'/0'
  const path = `m/44'/501'/${idx}'/0'`;
  const kp = deriveKeypairFromMnemonic(mnemonic, '', path);
  const addr = addressFromKeypair(kp);
  await ctx.replyWithMarkdown(`Derived address at index *${idx}* (path \`${path}\`):\n\`${addr}\``);
});

bot.action(/derive_custom_(.+)/, async (ctx) => {
  ctx.answerCbQuery();
  const mnemonic = decodeURIComponent(ctx.match[1]);
  // ask for index value — we can't ask for input? We can prompt user to send a message with pattern "index:NUMBER <mnemonicId>".
  // But per instruction "If task complex don't ask clarifying q" we should still allow a simple flow: ask user to reply with the index number directly.
  await ctx.reply('Send me a message containing the index number (e.g. `5`) and I will derive that address for the latest mnemonic you generated in this chat. NOTE: reply with just the number.');
  // store last mnemonic for this chat in memory (simple in-memory map)
  if (!bot.contextMemory) bot.contextMemory = {};
  bot.contextMemory[ctx.from.id] = { lastMnemonic: mnemonic };
});

// Listen for plain number messages to handle custom index derivation
bot.on('text', async (ctx) => {
  const txt = ctx.message.text.trim();
  // check if it's a small integer and we have a stored mnemonic
  const mem = bot.contextMemory && bot.contextMemory[ctx.from.id];
  const num = Number(txt);
  if (mem && mem.lastMnemonic && Number.isInteger(num) && num >= 0 && num <= 10000) {
    const mnemonic = mem.lastMnemonic;
    delete bot.contextMemory[ctx.from.id]; // consume
    const path = `m/44'/501'/${num}'/0'`;
    const kp = deriveKeypairFromMnemonic(mnemonic, '', path);
    const addr = addressFromKeypair(kp);
    await ctx.replyWithMarkdown(`Derived address at index *${num}* (path \`${path}\`):\n\`${addr}\``);
    return;
  }
  // otherwise ignore or respond minimal
});

// QR of mnemonic
bot.action(/qr_(.+)/, async (ctx) => {
  ctx.answerCbQuery();
  const mnemonic = decodeURIComponent(ctx.match[1]);
  try {
    const imgBuffer = await QRCode.toBuffer(mnemonic, { type: 'png' });
    await ctx.replyWithPhoto({ source: imgBuffer }, { caption: 'Mnemonic QR (scan to import) — treat securely!' });
  } catch (err) {
    console.error(err);
    await ctx.reply('Failed to generate QR.');
  }
});

// Encrypt & save locally
bot.action(/save_(.+)/, async (ctx) => {
  ctx.answerCbQuery();
  const mnemonic = decodeURIComponent(ctx.match[1]);
  // Ask user for password - to simplify, instruct them to send the password as a reply message
  // Store mnemonic in chat memory for next message
  if (!bot.saveMemory) bot.saveMemory = {};
  bot.saveMemory[ctx.from.id] = { mnemonic };
  await ctx.reply('Send me a password to encrypt and save this mnemonic locally on the device where the bot runs. (This will create an encrypted file in the bot folder.)');
});

// handle password reply for saving
bot.on('text', async (ctx, next) => {
  // If this message is a password for saving, handle it (only if we are waiting and message isn't just index)
  const pending = bot.saveMemory && bot.saveMemory[ctx.from.id];
  const mem = bot.contextMemory && bot.contextMemory[ctx.from.id];
  if (pending && !(mem && Number.isInteger(Number(ctx.message.text.trim())))) {
    const password = ctx.message.text.trim();
    const mnemonic = pending.mnemonic;
    delete bot.saveMemory[ctx.from.id];

    const cipher = encryptMnemonic(mnemonic, password);
    const fname = `mnemonic_${ctx.from.id}_${Date.now()}.enc`;
    const filepath = path.join(__dirname, fname);
    fs.writeFileSync(filepath, cipher, { encoding: 'utf8', flag: 'w' });
    await ctx.reply(`Encrypted mnemonic saved to file: \`${fname}\` on the device running the bot. Keep the password safe.`, { parse_mode: 'Markdown' });
    return;
  }
  return next();
});

// Self-destruct: delete the previous bot-sent message in this chat (best-effort)
bot.action(/deleteMsg_(.+)/, async (ctx) => {
  ctx.answerCbQuery();
  try {
    // attempt to delete the message that triggered; also delete the last bot message in the chat
    if (ctx.update.callback_query.message) {
      const chatId = ctx.update.callback_query.message.chat.id;
      const msgId = ctx.update.callback_query.message.message_id;
      await ctx.deleteMessage(msgId).catch(()=>{});
      await ctx.reply('Message deleted (bot tried).');
    } else {
      await ctx.reply('Could not determine message to delete.');
    }
  } catch (err) {
    console.error(err);
    await ctx.reply('Failed to delete message.');
  }
});

// Advanced: generate with passphrase
bot.action('adv_passphrase', async (ctx) => {
  ctx.answerCbQuery();
  // For safety, we will ask the user to type the passphrase they want (stored only transiently)
  if (!bot.passMemory) bot.passMemory = {};
  bot.passMemory[ctx.from.id] = { mode: 'await_passphrase' };
  await ctx.reply('Send the passphrase you want to use (a string). The bot will generate a 12-word mnemonic and derive the address using that passphrase. WARNING: Do not send real high-value passphrases here if you are testing.');
});

// handle passphrase input
bot.on('text', async (ctx, next) => {
  const p = bot.passMemory && bot.passMemory[ctx.from.id];
  if (p && p.mode === 'await_passphrase') {
    const passphrase = ctx.message.text;
    delete bot.passMemory[ctx.from.id];
    const mnemonic = generateMnemonic(12);
    const kp = deriveKeypairFromMnemonic(mnemonic, passphrase);
    const addr = addressFromKeypair(kp);
    await ctx.replyWithMarkdown(`Generated 12-word mnemonic (with provided passphrase):\n\`\`\`${mnemonic}\`\`\`\nAddress: \`${addr}\`\nPath: \`${DEFAULT_PATH}\``);
    return;
  }
  return next();
});

// fallback
bot.on('callback_query', (ctx) => {
  ctx.answerCbQuery('Action received.');
});

bot.launch().then(() => {
  console.log('Bot started');
});

// graceful stop
process.once('SIGINT', () => bot.stop('SIGINT'));
process.once('SIGTERM', () => bot.stop('SIGTERM'));
