(* support.sml -- shared hex helpers plus the canonical RFC 8439 / NIST GCM
   test vectors used across the AEAD suite.

   Vectors:
   - Poly1305 one-time MAC: RFC 8439 section 2.5.2.
   - ChaCha20-Poly1305 AEAD: RFC 8439 section 2.8.2 (the "sunscreen" example).
   - AES-128-GCM / AES-256-GCM: McGrew & Viega Appendix B test cases 4 and 16
     (the de-facto NIST GCM known-answer vectors), 96-bit IV, with AAD. *)

structure Support =
struct
  fun fromHex s =
    let
      val s = String.translate
                (fn c => if Char.isSpace c then "" else String.str c) s
      fun hd c =
        if c >= #"0" andalso c <= #"9" then Char.ord c - Char.ord #"0"
        else if c >= #"a" andalso c <= #"f" then Char.ord c - Char.ord #"a" + 10
        else if c >= #"A" andalso c <= #"F" then Char.ord c - Char.ord #"A" + 10
        else raise Fail ("bad hex char: " ^ String.str c)
      val n = String.size s div 2
    in
      String.implode (List.tabulate (n, fn i =>
        Char.chr (hd (String.sub (s, 2*i)) * 16 + hd (String.sub (s, 2*i+1)))))
    end

  fun toHex s =
    String.concat (List.map (fn c =>
      let val v = Char.ord c
          fun d x = String.str (String.sub ("0123456789abcdef", x))
      in d (v div 16) ^ d (v mod 16) end) (String.explode s))

  (* ---- Poly1305 (RFC 8439 2.5.2) ---- *)
  val polyKey = fromHex
    "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b"
  val polyMsg = "Cryptographic Forum Research Group"
  val polyTag = "a8061dc1305136c6c22b8baf0c0127a9"

  (* ---- ChaCha20-Poly1305 AEAD (RFC 8439 2.8.2) ---- *)
  val chachaKey = fromHex
    "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
  val chachaNonce = fromHex "070000004041424344454647"
  val chachaAad   = fromHex "50515253c0c1c2c3c4c5c6c7"
  val chachaPlain =
    "Ladies and Gentlemen of the class of '99: If I could offer you only "
    ^ "one tip for the future, sunscreen would be it."
  (* ciphertext || 16-byte tag, byte-exact from the RFC *)
  val chachaSealed =
      "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
    ^ "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
    ^ "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
    ^ "3ff4def08e4b7a9de576d26586cec64b6116"
    ^ "1ae10b594f09e26a7e902ecbd0600691"

  (* ---- AES-GCM (McGrew/NIST Appendix B), shared P/A/IV ---- *)
  val gcmIv    = fromHex "cafebabefacedbaddecaf888"
  val gcmPlain = fromHex
    ("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
     ^ "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
  val gcmAad   = fromHex "feedfacedeadbeeffeedfacedeadbeefabaddad2"

  (* Test Case 4: AES-128 *)
  val gcm128Key    = fromHex "feffe9928665731c6d6a8f9467308308"
  val gcm128Sealed =
      "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
    ^ "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091"
    ^ "5bc94fbc3221a5db94fae95ae7121a47"

  (* Test Case 16: AES-256 *)
  val gcm256Key    = fromHex
    "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308"
  val gcm256Sealed =
      "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
    ^ "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
    ^ "76fc6ece0f4e1768cddf8853bb2d551b"

  fun optStr NONE = "NONE"
    | optStr (SOME s) = "SOME " ^ toHex s
end
