(* sml-aead demo: seal one message under all three AEAD algorithms through the
   unified facade, print the ciphertext||tag as hex, and confirm authenticated
   decryption round-trips. All inputs are fixed, so the output is fully
   deterministic and byte-identical across MLton and Poly/ML. *)

fun line s = print (s ^ "\n")

fun toHex s =
  String.concat (List.map (fn c =>
    let val v = Char.ord c
        fun d x = String.str (String.sub ("0123456789abcdef", x))
    in d (v div 16) ^ d (v mod 16) end) (String.explode s))

val () = line "sml-aead demo"
val () = line "============="

val plaintext = "attack at dawn"
val aad       = "hdr:v1"

fun keyOf alg = String.implode (List.tabulate (Aead.keyLen alg, fn i => Char.chr (i mod 256)))
fun nonceOf alg = String.implode (List.tabulate (Aead.nonceLen alg, fn i => Char.chr (16 + i)))

fun show (name, alg) =
  let
    val key    = keyOf alg
    val nonce  = nonceOf alg
    val sealed = Aead.seal alg {key=key, nonce=nonce, aad=aad, plaintext=plaintext}
    val opened = Aead.open' alg {key=key, nonce=nonce, aad=aad, ciphertext=sealed}
    val ok     = opened = SOME plaintext
  in
    line (name ^ ":");
    line ("  sealed  : " ^ toHex sealed);
    line ("  opened  : " ^ Bool.toString ok)
  end

val () = line ("plaintext : " ^ plaintext)
val () = line ("aad       : " ^ aad)
val () = line ""
val () = List.app show
  [ ("ChaCha20-Poly1305", Aead.ChaCha20Poly1305)
  , ("AES-128-GCM",       Aead.AesGcm128)
  , ("AES-256-GCM",       Aead.AesGcm256) ]

val () = line ""
val () = line ("Poly1305 MAC of \"" ^ plaintext ^ "\" under a fixed key:")
val () = line ("  " ^ Aead.Poly1305.macHex (keyOf Aead.ChaCha20Poly1305) plaintext)
