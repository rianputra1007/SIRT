/**
 * SiRT - Aplikasi Lingkungan RT (Google Apps Script, terikat ke Google Sheets)
 * Keamanan: login HP+PIN (hash+salt, batas percobaan), sesi di cache, peran di server,
 * validasi input, anti formula-injection, kunci penulisan, log audit, hanya fungsi publik masuk() & api().
 */
const SKEMA = {
  Warga: ['ID', 'Nama', 'HP', 'Blok', 'Role', 'Status', 'PinHash', 'Salt'],
  Iuran: ['ID', 'Bulan', 'WargaID', 'Jumlah', 'Tanggal', 'Dicatat'],
  Kas: ['ID', 'Tanggal', 'Jenis', 'Keterangan', 'Jumlah', 'Dicatat'],
  Pengumuman: ['ID', 'Tanggal', 'Judul', 'Isi', 'Penulis'],
  Pengaduan: ['ID', 'Tanggal', 'WargaID', 'Judul', 'Isi', 'Status', 'Tanggapan'],
  Kendaraan: ['ID', 'WargaID', 'Jenis', 'Plat', 'Merek', 'Warna', 'Dicatat'],
  Log: ['Waktu', 'Pelaku', 'Aksi', 'Detail']
};
const TEKS = ['ID', 'HP', 'Bulan', 'Tanggal', 'PinHash', 'Salt', 'Blok', 'WargaID', 'Plat'];
const SEMUA = ['admin', 'bendahara', 'warga'], KEUANGAN = ['admin', 'bendahara'];

// ALLOWALL dibutuhkan agar halaman pembungkus PWA (folder pwa) bisa menampilkan aplikasi.
// Perlindungan clickjacking: Index.html menolak tampil di situs selain script.google.com dan PWA_ORIGIN.
function doGet() {
  return HtmlService.createHtmlOutputFromFile('Index').setTitle('SiRT')
    .addMetaTag('viewport', 'width=device-width, initial-scale=1')
    .setXFrameOptionsMode(HtmlService.XFrameOptionsMode.ALLOWALL);
}
function onOpen() { SpreadsheetApp.getUi().createMenu('SiRT').addItem('Setup awal', 'setup').addToUi(); }

/* ---------- Setup (dijalankan pemilik dari menu SiRT) ---------- */
function setup() {
  const ss = SpreadsheetApp.getActive(), ui = SpreadsheetApp.getUi(), me = Session.getEffectiveUser().getEmail();
  Object.keys(SKEMA).forEach(n => {
    const s = ss.getSheetByName(n) || ss.insertSheet(n);
    if (s.getLastRow() === 0) {
      s.appendRow(SKEMA[n]); s.setFrozenRows(1);
      SKEMA[n].forEach((k, i) => { if (TEKS.includes(k)) s.getRange(1, i + 1, s.getMaxRows()).setNumberFormat('@'); });
    }
    if (s.getProtections(SpreadsheetApp.ProtectionType.SHEET).length) return;
    const p = s.protect().setDescription('Dikelola aplikasi SiRT');
    p.removeEditors(p.getEditors().filter(e => e.getEmail() !== me));
  });
  if (baca_('Warga').length === 0) {
    const nama = ui.prompt('Nama Ketua RT (admin pertama):').getResponseText();
    const hp = ui.prompt('Nomor HP admin (untuk login):').getResponseText().replace(/\D/g, '');
    const pin = pinBaru_(), id = id_();
    tulis_('Warga', { ID: id, Nama: nama, HP: hp, Blok: '-', Role: 'admin', Status: 'aktif' });
    setPin_(id, pin);
    ui.alert('Admin dibuat.\nHP: ' + hp + '\nPIN sementara: ' + pin + '\nSegera ganti PIN setelah login.');
  }
}

/* ---------- Helper privat (akhiran _ tidak bisa dipanggil dari browser) ---------- */
const sh_ = n => SpreadsheetApp.getActive().getSheetByName(n);
const id_ = () => Utilities.getUuid().slice(0, 8);
const hari_ = () => Utilities.formatDate(new Date(), 'Asia/Jakarta', 'yyyy-MM-dd');
function baca_(n) {
  const v = sh_(n).getDataRange().getValues(), h = v.shift();
  return v.map(r => Object.fromEntries(h.map((k, i) => [k, r[i]])));
}
function bersih_(v) { // cegah formula injection & batasi panjang
  if (typeof v === 'number') return v;
  v = String(v == null ? '' : v).trim().slice(0, 2000);
  return /^[=+\-@]/.test(v) ? "'" + v : v;
}
function tulis_(n, o) { sh_(n).appendRow(SKEMA[n].map(k => bersih_(o[k]))); }
function ubah_(n, id, patch) {
  const s = sh_(n), v = s.getDataRange().getValues(), h = v[0], i = v.findIndex((r, k) => k > 0 && String(r[0]) === id);
  if (i < 0) throw new Error('Data tidak ditemukan');
  Object.keys(patch).forEach(k => s.getRange(i + 1, h.indexOf(k) + 1).setValue(bersih_(patch[k])));
}
function hapus_(n, id) {
  const s = sh_(n), v = s.getDataRange().getValues(), i = v.findIndex((r, k) => k > 0 && String(r[0]) === id);
  if (i < 0) throw new Error('Data tidak ditemukan');
  s.deleteRow(i + 1);
}
function wajib_(v, max) {
  v = String(v == null ? '' : v).trim();
  if (!v || v.length > max) throw new Error('Isian wajib diisi (maks ' + max + ' karakter)');
  return v;
}
function angka_(v) {
  const n = Number(v);
  if (!isFinite(n) || n <= 0 || n > 1e9) throw new Error('Jumlah tidak valid');
  return Math.round(n);
}
function log_(pelaku, aksi, detail) { sh_('Log').appendRow([new Date(), bersih_(pelaku), aksi, bersih_(detail)]); }
function hash_(pin, salt) {
  return 'h' + Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, salt + pin, Utilities.Charset.UTF_8)
    .map(b => ('0' + (b & 0xff).toString(16)).slice(-2)).join('');
}
function pinBaru_() { return String(parseInt(Utilities.getUuid().replace(/-/g, '').slice(0, 8), 16) % 900000 + 100000); }
function setPin_(id, pin) { const salt = Utilities.getUuid(); ubah_('Warga', id, { Salt: salt, PinHash: hash_(pin, salt) }); }
function nama_() { const m = {}; baca_('Warga').forEach(w => m[w.ID] = w.Nama); return m; }

function pengguna_(token) {
  const id = CacheService.getScriptCache().get('s_' + String(token));
  const w = id && baca_('Warga').find(x => String(x.ID) === id && x.Status === 'aktif');
  if (!w) throw new Error('Sesi berakhir, silakan masuk kembali.');
  return w;
}

/* ---------- Fungsi publik 1: masuk ---------- */
function masuk(hp, pin) {
  hp = String(hp || '').replace(/\D/g, ''); pin = String(pin || '');
  const c = CacheService.getScriptCache(), k = 'gagal_' + hp, n = Number(c.get(k) || 0);
  if (n >= 5) return { ok: false, pesan: 'Terlalu banyak percobaan. Coba lagi 15 menit lagi.' };
  const w = baca_('Warga').find(r => String(r.HP) === hp && r.Status === 'aktif');
  if (!w || hash_(pin, String(w.Salt)) !== w.PinHash) {
    c.put(k, String(n + 1), 900); log_(hp, 'login-gagal', ''); return { ok: false, pesan: 'Nomor HP atau PIN salah.' };
  }
  c.remove(k);
  const t = Utilities.getUuid() + Utilities.getUuid();
  c.put('s_' + t, String(w.ID), 21600); log_(w.Nama, 'login', '');
  return { ok: true, token: t, profil: { Nama: w.Nama, Role: w.Role, Blok: w.Blok, HP: String(w.HP) } };
}

/* ---------- Fungsi publik 2: api (semua aksi lewat sini, dicek peran) ---------- */
const AKSI = {
  'dash': { r: SEMUA, f: u => {
    const saldo = baca_('Kas').reduce((a, x) => a + (x.Jenis === 'masuk' ? 1 : -1) * Number(x.Jumlah), 0);
    return { saldo, kk: baca_('Warga').filter(w => w.Status === 'aktif').length, info: baca_('Pengumuman').slice(-3).reverse() };
  } },
  'info.list': { r: SEMUA, f: () => baca_('Pengumuman').reverse() },
  'info.tulis': { r: ['admin'], w: 1, f: (u, d) => tulis_('Pengumuman', { ID: id_(), Tanggal: hari_(), Judul: wajib_(d.Judul, 100), Isi: wajib_(d.Isi, 1500), Penulis: u.Nama }) },
  'warga.list': { r: KEUANGAN, f: () => baca_('Warga').map(w => ({ ID: w.ID, Nama: w.Nama, HP: w.HP, Blok: w.Blok, Role: w.Role, Status: w.Status })) },
  'warga.simpan': { r: ['admin'], w: 1, f: (u, d) => {
    const o = { Nama: wajib_(d.Nama, 60), Blok: wajib_(d.Blok, 20), HP: String(d.HP || '').replace(/\D/g, ''), Role: d.Role, Status: d.Status || 'aktif' };
    if (!/^\d{9,15}$/.test(o.HP)) throw new Error('Nomor HP tidak valid');
    if (!SEMUA.includes(o.Role) || !['aktif', 'nonaktif'].includes(o.Status)) throw new Error('Peran/status tidak valid');
    if (baca_('Warga').some(x => String(x.HP) === o.HP && String(x.ID) !== d.ID)) throw new Error('Nomor HP sudah terdaftar');
    if (d.ID) {
      if (d.ID === String(u.ID) && (o.Role !== 'admin' || o.Status !== 'aktif')) throw new Error('Tidak bisa menurunkan akun sendiri');
      ubah_('Warga', d.ID, o); return {};
    }
    const id = id_(), pin = pinBaru_(); tulis_('Warga', Object.assign({ ID: id }, o)); setPin_(id, pin); return { pin };
  } },
  'warga.resetpin': { r: ['admin'], w: 1, f: (u, d) => { const p = pinBaru_(); setPin_(wajib_(d.ID, 20), p); return { pin: p }; } },
  'iuran.list': { r: SEMUA, f: u => {
    const n = nama_(), x = baca_('Iuran').filter(r => u.Role !== 'warga' || String(r.WargaID) === String(u.ID));
    return x.map(r => Object.assign({}, r, { Nama: n[r.WargaID] })).reverse();
  } },
  'iuran.catat': { r: KEUANGAN, w: 1, f: (u, d) => {
    const w = baca_('Warga').find(x => String(x.ID) === String(d.WargaID)); if (!w) throw new Error('Warga tidak ditemukan');
    const b = String(d.Bulan), j = angka_(d.Jumlah);
    if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(b)) throw new Error('Bulan tidak valid');
    if (baca_('Iuran').some(x => String(x.WargaID) === String(w.ID) && x.Bulan === b)) throw new Error('Iuran bulan ini sudah dicatat');
    tulis_('Iuran', { ID: id_(), Bulan: b, WargaID: w.ID, Jumlah: j, Tanggal: hari_(), Dicatat: u.Nama });
    tulis_('Kas', { ID: id_(), Tanggal: hari_(), Jenis: 'masuk', Keterangan: 'Iuran ' + b + ' - ' + w.Nama, Jumlah: j, Dicatat: u.Nama });
  } },
  'kas.list': { r: SEMUA, f: () => baca_('Kas').reverse() },
  'kas.catat': { r: KEUANGAN, w: 1, f: (u, d) => {
    if (!['masuk', 'keluar'].includes(d.Jenis)) throw new Error('Jenis tidak valid');
    tulis_('Kas', { ID: id_(), Tanggal: hari_(), Jenis: d.Jenis, Keterangan: wajib_(d.Keterangan, 120), Jumlah: angka_(d.Jumlah), Dicatat: u.Nama });
  } },
  'aduan.list': { r: SEMUA, f: u => {
    const n = nama_();
    return baca_('Pengaduan').filter(r => u.Role === 'admin' || String(r.WargaID) === String(u.ID)).map(r => Object.assign({}, r, { Nama: n[r.WargaID] })).reverse();
  } },
  'aduan.kirim': { r: SEMUA, w: 1, f: (u, d) => tulis_('Pengaduan', { ID: id_(), Tanggal: hari_(), WargaID: u.ID, Judul: wajib_(d.Judul, 100), Isi: wajib_(d.Isi, 1500), Status: 'baru', Tanggapan: '' }) },
  'aduan.tanggapi': { r: ['admin'], w: 1, f: (u, d) => {
    if (!['baru', 'diproses', 'selesai'].includes(d.Status)) throw new Error('Status tidak valid');
    ubah_('Pengaduan', wajib_(d.ID, 20), { Status: d.Status, Tanggapan: String(d.Tanggapan || '').slice(0, 500) });
  } },
  'akun.pin': { r: SEMUA, w: 1, f: (u, d) => {
    if (hash_(String(d.Lama), String(u.Salt)) !== u.PinHash) throw new Error('PIN lama salah');
    if (!/^\d{6}$/.test(String(d.Baru))) throw new Error('PIN baru harus 6 angka');
    setPin_(String(u.ID), String(d.Baru));
  } },
  'akun.ubah': { r: SEMUA, w: 1, f: (u, d) => {
    const o = { Nama: wajib_(d.Nama, 60), Blok: wajib_(d.Blok, 20), HP: String(d.HP || '').replace(/\D/g, '') };
    if (!/^\d{9,15}$/.test(o.HP)) throw new Error('Nomor HP tidak valid');
    if (baca_('Warga').some(x => String(x.HP) === o.HP && String(x.ID) !== String(u.ID))) throw new Error('Nomor HP sudah dipakai');
    ubah_('Warga', String(u.ID), o);
  } },
  'kend.list': { r: SEMUA, f: u => {
    const n = nama_();
    return baca_('Kendaraan').filter(r => u.Role === 'admin' || String(r.WargaID) === String(u.ID)).map(r => Object.assign({}, r, { Nama: n[r.WargaID] })).reverse();
  } },
  'kend.simpan': { r: SEMUA, w: 1, f: (u, d) => {
    const adm = u.Role === 'admin', wid = adm ? String(d.WargaID) : String(u.ID);
    if (!baca_('Warga').some(x => String(x.ID) === wid)) throw new Error('Pemilik tidak ditemukan');
    const o = { WargaID: wid, Jenis: d.Jenis, Plat: String(d.Plat || '').toUpperCase().replace(/[^A-Z0-9]/g, ''), Merek: wajib_(d.Merek, 40), Warna: wajib_(d.Warna, 20), Dicatat: u.Nama };
    if (!['Motor', 'Mobil', 'Lainnya'].includes(o.Jenis)) throw new Error('Jenis tidak valid');
    if (!/^[A-Z]{1,2}\d{1,4}[A-Z]{0,3}$/.test(o.Plat)) throw new Error('Plat nomor tidak valid');
    const ada = baca_('Kendaraan');
    if (ada.some(x => String(x.Plat) === o.Plat && String(x.ID) !== String(d.ID))) throw new Error('Plat sudah terdaftar');
    if (d.ID) {
      const lama = ada.find(x => String(x.ID) === String(d.ID));
      if (!lama || (!adm && String(lama.WargaID) !== String(u.ID))) throw new Error('Tidak diizinkan.');
      ubah_('Kendaraan', String(d.ID), o);
    } else tulis_('Kendaraan', Object.assign({ ID: id_() }, o));
  } },
  'kend.hapus': { r: SEMUA, w: 1, f: (u, d) => {
    const k = baca_('Kendaraan').find(x => String(x.ID) === String(d.ID));
    if (!k || (u.Role !== 'admin' && String(k.WargaID) !== String(u.ID))) throw new Error('Tidak diizinkan.');
    hapus_('Kendaraan', String(d.ID));
  } },
  'keluar': { r: SEMUA, f: (u, d, t) => { CacheService.getScriptCache().remove('s_' + t); } }
};

function api(token, aksi, d) {
  const lock = LockService.getScriptLock();
  try {
    const u = pengguna_(token), h = AKSI[aksi];
    if (!h || !h.r.includes(u.Role)) throw new Error('Tidak diizinkan.');
    d = d && typeof d === 'object' ? d : {};
    let hasil;
    if (h.w) { lock.waitLock(10000); hasil = h.f(u, d, token); log_(u.Nama, aksi, aksi === 'akun.pin' ? '' : JSON.stringify(d).slice(0, 200)); }
    else hasil = h.f(u, d, token);
    return { ok: true, data: hasil === undefined ? null : hasil };
  } catch (e) {
    return { ok: false, pesan: String(e.message || e) };
  } finally { try { lock.releaseLock(); } catch (x) {} }
}
