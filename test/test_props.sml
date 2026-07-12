(* test_props.sml -- sml-check property suite for the Aead facade.

   These properties exercise `Aead.seal`/`Aead.open'` across all three
   algorithms with RANDOM keys, nonces, aad and plaintext (as opposed to the
   fixed/deterministic vectors in test_vectors.sml and the fixed
   key/nonce helpers in test_facade.sml). Keys and nonces are always sized
   exactly via `Aead.keyLen`/`Aead.nonceLen` for the generated algorithm, so
   later generators (nonce, aad, plaintext) are chained with `Check.bind`
   since their shape depends on the earlier-generated `alg` (and, for the
   tamper properties, on the sealed ciphertext itself). This is the same
   dependent-generator idiom as sml-fenwick's "update adds delta" property.

   The tamper-detection properties (2 and 3) are the most safety-critical
   ones here: for an AEAD scheme, silently accepting a modified
   ciphertext/tag or a modified aad is a authentication-bypass bug. *)

structure PropTests =
struct
  open Harness

  val seed : Check.seed = 0wx1

  (* ---- Generators ------------------------------------------------------ *)

  (* A raw byte string of exact length n (one char per byte, 0-255). *)
  fun genBytesLen (n : int) : string Check.gen =
    Check.map (String.implode o List.map Char.chr) (Check.listOfLen n (Check.choose (0, 255)))

  val genAlg : Aead.alg Check.gen =
    Check.elements [Aead.ChaCha20Poly1305, Aead.AesGcm128, Aead.AesGcm256]

  (* Variable-length plaintext/aad, 0..200 bytes. *)
  val genPtLen : int Check.gen = Check.choose (0, 200)

  fun showBytes s = "<" ^ Int.toString (String.size s) ^ " bytes>"

  fun algName Aead.ChaCha20Poly1305 = "ChaCha20Poly1305"
    | algName Aead.AesGcm128 = "AesGcm128"
    | algName Aead.AesGcm256 = "AesGcm256"

  (* Flip one byte of s at position i (increment mod 256, so it always
     actually changes the byte). *)
  fun flipAt (s, i) =
    String.substring (s, 0, i)
    ^ String.str (Char.chr ((Char.ord (String.sub (s, i)) + 1) mod 256))
    ^ String.extract (s, i + 1, NONE)

  (* ---- Property 1: seal/open' round-trips ------------------------------ *)

  val genRoundTrip =
    Check.bind genAlg (fn alg =>
      Check.bind (genBytesLen (Aead.keyLen alg)) (fn key =>
        Check.bind (genBytesLen (Aead.nonceLen alg)) (fn nonce =>
          Check.bind genPtLen (fn aadLen =>
            Check.bind (genBytesLen aadLen) (fn aad =>
              Check.bind genPtLen (fn ptLen =>
                Check.map (fn pt => (alg, key, nonce, aad, pt))
                  (genBytesLen ptLen)))))))

  fun showRoundTrip (alg, key, nonce, aad, pt) =
    algName alg ^ " key=" ^ showBytes key ^ " nonce=" ^ showBytes nonce
    ^ " aad=" ^ showBytes aad ^ " pt=" ^ showBytes pt

  fun predRoundTrip (alg, key, nonce, aad, pt) =
    Aead.open' alg
      {key = key, nonce = nonce, aad = aad,
       ciphertext = Aead.seal alg {key = key, nonce = nonce, aad = aad, plaintext = pt}}
    = SOME pt

  (* ---- Property 2: tampering with the ciphertext/tag ------------------- *)

  val genCiphertextTamper =
    Check.bind genAlg (fn alg =>
      Check.bind (genBytesLen (Aead.keyLen alg)) (fn key =>
        Check.bind (genBytesLen (Aead.nonceLen alg)) (fn nonce =>
          Check.bind genPtLen (fn aadLen =>
            Check.bind (genBytesLen aadLen) (fn aad =>
              Check.bind genPtLen (fn ptLen =>
                Check.bind (genBytesLen ptLen) (fn pt =>
                  let
                    val ct = Aead.seal alg {key = key, nonce = nonce, aad = aad, plaintext = pt}
                  in
                    (* tagLen = 16 is always appended, so ct is never empty
                       and String.size ct - 1 >= 0. *)
                    Check.map (fn idx => (alg, key, nonce, aad, ct, idx))
                      (Check.choose (0, String.size ct - 1))
                  end)))))))

  fun showCiphertextTamper (alg, key, nonce, aad, ct, idx) =
    algName alg ^ " key=" ^ showBytes key ^ " nonce=" ^ showBytes nonce
    ^ " aad=" ^ showBytes aad ^ " ct=" ^ showBytes ct ^ " idx=" ^ Int.toString idx

  fun predCiphertextTamper (alg, key, nonce, aad, ct, idx) =
    let val tamperedCt = flipAt (ct, idx)
    in Aead.open' alg {key = key, nonce = nonce, aad = aad, ciphertext = tamperedCt} = NONE
    end

  (* ---- Property 3: tampering with the aad ------------------------------ *)

  val genAadTamper =
    Check.bind genAlg (fn alg =>
      Check.bind (genBytesLen (Aead.keyLen alg)) (fn key =>
        Check.bind (genBytesLen (Aead.nonceLen alg)) (fn nonce =>
          (* nonempty aad, so there's always a byte to flip *)
          Check.bind (Check.choose (1, 200)) (fn aadLen =>
            Check.bind (genBytesLen aadLen) (fn aad =>
              Check.bind genPtLen (fn ptLen =>
                Check.bind (genBytesLen ptLen) (fn pt =>
                  Check.map (fn idx => (alg, key, nonce, aad, pt, idx))
                    (Check.choose (0, aadLen - 1)))))))))

  fun showAadTamper (alg, key, nonce, aad, pt, idx) =
    algName alg ^ " key=" ^ showBytes key ^ " nonce=" ^ showBytes nonce
    ^ " aad=" ^ showBytes aad ^ " pt=" ^ showBytes pt ^ " idx=" ^ Int.toString idx

  fun predAadTamper (alg, key, nonce, aad, pt, idx) =
    let
      val ct = Aead.seal alg {key = key, nonce = nonce, aad = aad, plaintext = pt}
      val tamperedAad = flipAt (aad, idx)
    in
      Aead.open' alg {key = key, nonce = nonce, aad = tamperedAad, ciphertext = ct} = NONE
    end

  (* ---- Property 4: different nonces give different ciphertexts --------- *)

  val genNonceDiff =
    Check.bind genAlg (fn alg =>
      Check.bind (genBytesLen (Aead.keyLen alg)) (fn key =>
        Check.bind (genBytesLen (Aead.nonceLen alg)) (fn nonce1 =>
          Check.bind (genBytesLen (Aead.nonceLen alg)) (fn nonce2 =>
            Check.bind genPtLen (fn aadLen =>
              Check.bind (genBytesLen aadLen) (fn aad =>
                Check.bind genPtLen (fn ptLen =>
                  Check.map (fn pt => (alg, key, nonce1, nonce2, aad, pt))
                    (genBytesLen ptLen))))))))

  fun showNonceDiff (alg, key, nonce1, nonce2, aad, pt) =
    algName alg ^ " key=" ^ showBytes key
    ^ " nonce1=" ^ showBytes nonce1 ^ " nonce2=" ^ showBytes nonce2
    ^ " aad=" ^ showBytes aad ^ " pt=" ^ showBytes pt

  fun predNonceDiff (alg, key, nonce1, nonce2, aad, pt) =
    (* If the two random nonces happen to collide (vanishingly unlikely but
       not impossible), the property holds vacuously. *)
    nonce1 = nonce2
    orelse Aead.seal alg {key = key, nonce = nonce1, aad = aad, plaintext = pt}
           <> Aead.seal alg {key = key, nonce = nonce2, aad = aad, plaintext = pt}

  (* ---- Suite ------------------------------------------------------------ *)

  fun run () =
    let
      val () = section "Aead: properties (sml-check, seed 0wx1)"

      val () =
        Harness.check "prop: seal/open' round-trips the original plaintext"
          (case Check.quickCheck
                  (Check.forAll genRoundTrip showRoundTrip predRoundTrip) of
               Check.Passed _ => true
             | Check.Failed _ => false)

      val () =
        Harness.check "prop: tampering with the ciphertext/tag causes open' to fail"
          (case Check.quickCheck
                  (Check.forAll genCiphertextTamper showCiphertextTamper predCiphertextTamper) of
               Check.Passed _ => true
             | Check.Failed _ => false)

      val () =
        Harness.check "prop: tampering with the AAD causes open' to fail"
          (case Check.quickCheck
                  (Check.forAll genAadTamper showAadTamper predAadTamper) of
               Check.Passed _ => true
             | Check.Failed _ => false)

      val () =
        Harness.check "prop: different nonces give different ciphertexts for the same plaintext+aad"
          (case Check.quickCheck
                  (Check.forAll genNonceDiff showNonceDiff predNonceDiff) of
               Check.Passed _ => true
             | Check.Failed _ => false)
    in
      ()
    end
end
