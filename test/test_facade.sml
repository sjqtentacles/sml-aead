(* test_facade.sml -- behaviour of the unified facade: parameter metadata,
   round-trips, tamper detection, and length validation, across all three
   algorithms. *)

structure FacadeTests =
struct
  open Harness
  open Support

  val algs = [("ChaCha20Poly1305", Aead.ChaCha20Poly1305),
              ("AesGcm128",        Aead.AesGcm128),
              ("AesGcm256",        Aead.AesGcm256)]

  fun flipLast s =
    let val n = String.size s in
      String.substring (s, 0, n - 1)
      ^ String.str (Char.chr ((Char.ord (String.sub (s, n - 1)) + 1) mod 256))
    end

  fun flipFirst s =
    String.str (Char.chr ((Char.ord (String.sub (s, 0)) + 1) mod 256))
    ^ String.extract (s, 1, NONE)

  fun keyOf alg = String.implode (List.tabulate (Aead.keyLen alg, fn i => Char.chr (i mod 256)))
  fun nonceOf alg = String.implode (List.tabulate (Aead.nonceLen alg, fn i => Char.chr (255 - i)))

  fun run () =
    let
      val () = section "metadata"
      val () = checkInt "tagLen" (16, Aead.tagLen)
      val () = checkInt "keyLen ChaCha20Poly1305" (32, Aead.keyLen Aead.ChaCha20Poly1305)
      val () = checkInt "keyLen AesGcm128" (16, Aead.keyLen Aead.AesGcm128)
      val () = checkInt "keyLen AesGcm256" (32, Aead.keyLen Aead.AesGcm256)
      val () = checkInt "nonceLen ChaCha20Poly1305" (12, Aead.nonceLen Aead.ChaCha20Poly1305)
      val () = checkInt "nonceLen AesGcm128" (12, Aead.nonceLen Aead.AesGcm128)

      val () = section "round-trip + tamper detection"
      val () = List.app (fn (name, alg) =>
        let
          val key = keyOf alg
          val nonce = nonceOf alg
          val aad = "associated-data"
          val pt = "the quick brown fox jumps over the lazy dog"
          val sealed = Aead.seal alg {key=key, nonce=nonce, aad=aad, plaintext=pt}
          fun op' s = Aead.open' alg {key=key, nonce=nonce, aad=aad, ciphertext=s}
        in
          check (name ^ ": sealed length = pt + tag")
            (String.size sealed = String.size pt + Aead.tagLen);
          check (name ^ ": open' round-trips") (op' sealed = SOME pt);
          check (name ^ ": flipped tag byte -> NONE") (op' (flipLast sealed) = NONE);
          check (name ^ ": flipped ciphertext byte -> NONE") (op' (flipFirst sealed) = NONE);
          check (name ^ ": wrong aad -> NONE")
            (Aead.open' alg {key=key, nonce=nonce, aad="other", ciphertext=sealed} = NONE);
          check (name ^ ": wrong nonce -> NONE")
            (Aead.open' alg {key=key, nonce=flipFirst nonce, aad=aad, ciphertext=sealed} = NONE);
          check (name ^ ": truncated below tag -> NONE")
            (op' (String.substring (sealed, 0, Aead.tagLen - 1)) = NONE)
        end) algs

      val () = section "every tag byte is checked"
      (* lengths on and off the 16-byte padding boundary *)
      val () = List.app (fn (name, alg) =>
        let
          val key = keyOf alg
          val nonce = nonceOf alg
          fun ok n =
            let
              val aad = CharVector.tabulate (n, fn i => Char.chr (i mod 256))
              val pt = CharVector.tabulate (n + 1, fn i => Char.chr (255 - i mod 256))
              val sealed = Aead.seal alg {key=key, nonce=nonce, aad=aad, plaintext=pt}
              fun op' s = Aead.open' alg {key=key, nonce=nonce, aad=aad, ciphertext=s}
              fun flip k =
                String.substring (sealed, 0, k)
                ^ flipFirst (String.extract (sealed, k, NONE))
            in
              op' sealed = SOME pt
              andalso List.all (fn i => op' (flip (n + 1 + i)) = NONE)
                        (List.tabulate (Aead.tagLen, fn i => i))
            end
        in
          check (name ^ ": any of the 16 tag bytes flipped -> NONE")
            (List.all ok [0, 1, 15, 16, 17, 63, 64])
        end) algs

      val () = section "empty plaintext / empty aad"
      val () = List.app (fn (name, alg) =>
        let
          val key = keyOf alg
          val nonce = nonceOf alg
          val sealed = Aead.seal alg {key=key, nonce=nonce, aad="", plaintext=""}
        in
          check (name ^ ": empty pt sealed = tag only") (String.size sealed = Aead.tagLen);
          check (name ^ ": empty pt round-trips")
            (Aead.open' alg {key=key, nonce=nonce, aad="", ciphertext=sealed} = SOME "")
        end) algs

      val () = section "length validation"
      val () = List.app (fn (name, alg) =>
        ( checkRaises (name ^ ": short key raises")
            (fn () => Aead.seal alg {key="short", nonce=nonceOf alg, aad="", plaintext="x"})
        ; checkRaises (name ^ ": short nonce raises")
            (fn () => Aead.seal alg {key=keyOf alg, nonce="bad", aad="", plaintext="x"})
        ; checkRaises (name ^ ": open' short key raises")
            (fn () => Aead.open' alg {key="short", nonce=nonceOf alg, aad="", ciphertext=""}) ))
        algs

      val () = section "Poly1305 key length"
      fun outcome f = (ignore (f ()); "accepted")
                      handle Aead.Aead m => m | e => exnName e
      val () = List.app (fn n =>
        let val key = CharVector.tabulate (n, fn i => Char.chr (i + 1))
            val msg = "key must be 32 bytes, got " ^ Int.toString n
        in
          checkString ("mac: " ^ Int.toString n ^ "-byte key")
            (msg, outcome (fn () => Aead.Poly1305.mac key "m"));
          checkString ("macHex: " ^ Int.toString n ^ "-byte key")
            (msg, outcome (fn () => Aead.Poly1305.macHex key "m"))
        end) [0, 31, 33]
    in () end
end
