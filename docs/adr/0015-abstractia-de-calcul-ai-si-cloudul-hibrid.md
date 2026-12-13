# ADR-0015: Abstracția de calcul AI (ComputeBackend, InferenceProvider) și pregătirea cloudului hibrid

* Stare: acceptată pentru implementare (v0.4, 2026-12-13)

## Context
v0.3 vorbește cu modelul printr-un client HTTP specific serviciului `ai`. Cerința: API intern
stabil, independent de producător și de motorul de inferență (llama.cpp, vLLM, nativ), CPU
obligatoriu, GPU/NPU opționale, fără a pretinde accelerare neimplementată.

## Decizie
1. ABI (`djenner_abi::compute`):
   * `BackendInfo` — `ComputeBackend` descris ca date: tip (CPU/GPU/NPU), loc (local / nod la
     distanță), stare (`Disponibil`, `Indisponibil`, `Neimplementat`), `verificat` (testat real);
   * `AIRequest` / `AIResponse` — cerere/răspuns de inferență, binare, versiune 1, independente
     de motor (mesaje cu rol, `max_tokens`, temperatură, mod text/pas JSON, termen, backend
     preferat și dacă e obligatoriu); răspunsul spune ce backend și ce furnizor a răspuns.
2. Crate-ul `user/aicore` (no_std, testat pe host): trăsătura `InferenceProvider`, `Router`
   (alege furnizorul după preferință, cu cădere pe CPU; refuză explicit „GPU obligatoriu” fără
   GPU verificat), și **backend-ul CPU nativ**: nuclee de calcul întregi (int8 × int8 → i32,
   cuantizare, softmax în virgulă fixă) testate pe host și în QEMU.
3. Serviciul `ai` devine ruterul: eticheta nouă `INFER` (AIRequest → AIResponse) și `BACKENDS`.
   Furnizorii v0.4: „openai-compat-http” (orice server compatibil OpenAI din laborator — azi
   llama.cpp pe CPU) și „cpu-nativ” (nuclee verificate, **fără model** — răspunde `Neimplementat`
   la inferență). GPU/NPU: niciun furnizor; raportate `Neimplementat`.
   Protocolul v0.3 (`CHAT`, `SYSTEM`, `CLOSE`) rămâne compatibil.
4. Cloud hibrid (`djenner_abi::cluster`): `NodeDescriptor`, `AgentPlacement`, plus
   `ResourceManager` în `aicore` (registru, plasare, eliminarea unui nod) — testat pe host; în
   sistem există nodul local și nodul de inferență al laboratorului.

## Limitări
* Programele din inelul 3 sunt compilate fără SSE, iar kernelul nu salvează starea FPU/SSE la
  comutare: backend-ul nativ e scalar, întreg. SIMD cere un ADR de kernel (salvarea
  contextului FPU, XSAVE) — v0.5+.
* Rularea nativă a unui model (GGUF) cere memorie (> 2 GiB), încărcare de pe disc și SIMD:
  nu face parte din v0.4.

## Implementare (v0.4, 2026-12-13)
* Crate-ul este `core/compute` (`djenner-compute`), nu `user/aicore`: așa intră în testele
  pe host ale spațiului de lucru (`cargo test --workspace`). Restul deciziei e neschimbat.
* `Router`-ul există ca tip testat pe host; serviciul `ai` folosește aceeași funcție de
  ordonare a candidaților (`provider::candidates`) și își execută singur furnizorii.
* Regula de plasare a agenților a fost precizată: un agent cere doar CPU-ul nodului local
  (procesele lui), nu un backend de inferență.
* Verificare: CMP-01…03 (QEMU), testele `djenner-compute` și ABI pe host.
