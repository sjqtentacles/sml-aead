(* test_vectors.sml -- byte-exact RFC 8439 / NIST GCM known-answer tests
   exercised through the unified Aead facade. *)

structure VectorTests =
struct
  open Harness
  open Support

  fun run () =
    let
      val () = section "Poly1305 one-time MAC (RFC 8439 2.5.2)"
      val () = checkString "macHex" (polyTag, Aead.Poly1305.macHex polyKey polyMsg)
      val () = checkString "mac/toHex" (polyTag, toHex (Aead.Poly1305.mac polyKey polyMsg))

      val () = section "ChaCha20-Poly1305 AEAD (RFC 8439 2.8.2)"
      val ccSealed = Aead.seal Aead.ChaCha20Poly1305
        {key = chachaKey, nonce = chachaNonce, aad = chachaAad, plaintext = chachaPlain}
      val () = checkString "seal = ciphertext||tag" (chachaSealed, toHex ccSealed)
      val () = checkString "open' recovers plaintext"
        (optStr (SOME chachaPlain),
         optStr (Aead.open' Aead.ChaCha20Poly1305
           {key = chachaKey, nonce = chachaNonce, aad = chachaAad, ciphertext = ccSealed}))

      val () = section "AES-128-GCM (McGrew/NIST case 4)"
      val g128 = Aead.seal Aead.AesGcm128
        {key = gcm128Key, nonce = gcmIv, aad = gcmAad, plaintext = gcmPlain}
      val () = checkString "seal = ciphertext||tag" (gcm128Sealed, toHex g128)
      val () = checkString "open' recovers plaintext"
        (optStr (SOME gcmPlain),
         optStr (Aead.open' Aead.AesGcm128
           {key = gcm128Key, nonce = gcmIv, aad = gcmAad, ciphertext = fromHex gcm128Sealed}))

      val () = section "AES-256-GCM (McGrew/NIST case 16)"
      val g256 = Aead.seal Aead.AesGcm256
        {key = gcm256Key, nonce = gcmIv, aad = gcmAad, plaintext = gcmPlain}
      val () = checkString "seal = ciphertext||tag" (gcm256Sealed, toHex g256)
      val () = checkString "open' recovers plaintext"
        (optStr (SOME gcmPlain),
         optStr (Aead.open' Aead.AesGcm256
           {key = gcm256Key, nonce = gcmIv, aad = gcmAad, ciphertext = fromHex gcm256Sealed}))
    in () end
end
