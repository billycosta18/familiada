// Wspólna logika losowania i szyfrowania (działa w przeglądarce i w Node).
// Każdy wynik jest zaszyfrowany (AES-256-GCM) kluczem wyprowadzonym z imienia,
// więc zaglądając w pliki strony nie zobaczysz wyników przypadkiem.
const Mikolaj = (() => {
  const ITERACJE = 200000;
  const enc = new TextEncoder();
  const dec = new TextDecoder();

  const doB64 = (u) => { let s = ""; u.forEach((b) => (s += String.fromCharCode(b))); return btoa(s); };
  const zB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  const losoweBajty = (n) => crypto.getRandomValues(new Uint8Array(n));

  const norm = (s) => s.trim().toLowerCase().normalize("NFD")
    .replace(/[̀-ͯ]/g, "").replace(/ł/g, "l").replace(/\s+/g, " ");

  function losowaLiczba(n) { // równomiernie z przedziału [0, n)
    const max = Math.floor(4294967296 / n) * n;
    const a = new Uint32Array(1);
    do crypto.getRandomValues(a); while (a[0] >= max);
    return a[0] % n;
  }

  async function klucz(kod, sol, iteracje, uzycie) {
    const baza = await crypto.subtle.importKey("raw", enc.encode(norm(kod)), "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
      { name: "PBKDF2", salt: sol, iterations: iteracje, hash: "SHA-256" },
      baza, { name: "AES-GCM", length: 256 }, false, [uzycie]);
  }

  // Wszyscy stają losowo w krąg, każdy kupuje prezent następnej osobie.
  // => nikt nie wylosuje siebie i nie ma par "na krzyż".
  function losuj(imiona) {
    const krag = [...imiona];
    for (let i = krag.length - 1; i > 0; i--) {
      const j = losowaLiczba(i + 1);
      [krag[i], krag[j]] = [krag[j], krag[i]];
    }
    const pary = {};
    krag.forEach((kto, i) => (pary[kto] = krag[(i + 1) % krag.length]));
    for (const kto of imiona) if (pary[kto] === kto) throw new Error("Błąd losowania");
    return pary;
  }

  async function przygotuj(imiona) {
    imiona = imiona.map((s) => s.trim()).filter(Boolean);
    if (imiona.length < 3) throw new Error("Potrzeba co najmniej 3 osób.");
    const widziane = new Set();
    for (const im of imiona) {
      if (widziane.has(norm(im))) throw new Error(`Imię "${im}" się powtarza - dodaj np. inicjał nazwiska.`);
      widziane.add(norm(im));
    }
    const pary = losuj(imiona);
    const osoby = {};
    for (const im of imiona) {
      const sol = losoweBajty(16);
      const iv = losoweBajty(12);
      const k = await klucz(im, sol, ITERACJE, "encrypt");
      const szyfr = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, k, enc.encode(pary[im])));
      osoby[norm(im)] = { imie: im, sol: doB64(sol), iv: doB64(iv), dane: doB64(szyfr) };
    }
    return { dane: { wersja: 2, iteracje: ITERACJE, utworzono: new Date().toISOString(), osoby } };
  }

  async function odkryj(dane, imie) {
    const wpis = dane.osoby[norm(imie)];
    if (!wpis) return { blad: "imie" };
    try {
      const k = await klucz(imie, zB64(wpis.sol), dane.iteracje, "decrypt");
      const tekst = await crypto.subtle.decrypt({ name: "AES-GCM", iv: zB64(wpis.iv) }, k, zB64(wpis.dane));
      return { imie: wpis.imie, wylosowal: dec.decode(tekst) };
    } catch {
      return { blad: "odczyt" };
    }
  }

  const doPliku = (dane) =>
    "// Zaszyfrowane wyniki losowania - nie zaglądaj, to i tak nic nie powie :)\n" +
    "window.LOSOWANIE = " + JSON.stringify(dane, null, 1) + ";\n";

  return { przygotuj, odkryj, norm, doPliku };
})();

if (typeof module !== "undefined") module.exports = Mikolaj;
