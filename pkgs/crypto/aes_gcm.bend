import Base
import ../primitives/bytes.bend as Bytes
import ../primitives/validated.bend as Validated

# ==============================================================================
# AES block cipher and AES-GCM (bsv-plan-aesgcm)
# Reference: FIPS 197 (AES), NIST SP 800-38D (GCM),
# ReferenceRepos/ts-stack/packages/sdk/src/primitives/AESGCM.ts and SymmetricKey.ts.
#
# The SDK profile uses a 32-byte key (AES-256), a 32-byte IV, a 16-byte tag and
# no AAD; this module also exposes AAD, IV, ciphertext and tag as separate pure
# inputs. The packet layout IV || ciphertext || tag is built by consumers.
#
# All values are bytes / wrapping U32 words. Nat holds only structural counts
# (block indices, bit indices, byte lengths of short messages). Decryption
# computes the tag before releasing plaintext: a failed authentication returns
# Fail{AuthenticationFailed{}} and never a successful plaintext result.
# ==============================================================================

# ------------------------------------------------------------------------------
# S-box, byte/word helpers.
# ------------------------------------------------------------------------------

def sbox_table() -> +List<U32>:
  [
    99, 124, 119, 123, 242, 107, 111, 197, 48, 1, 103, 43, 254, 215, 171, 118,
    202, 130, 201, 125, 250, 89, 71, 240, 173, 212, 162, 175, 156, 164, 114, 192,
    183, 253, 147, 38, 54, 63, 247, 204, 52, 165, 229, 241, 113, 216, 49, 21,
    4, 199, 35, 195, 24, 150, 5, 154, 7, 18, 128, 226, 235, 39, 178, 117,
    9, 131, 44, 26, 27, 110, 90, 160, 82, 59, 214, 179, 41, 227, 47, 132,
    83, 209, 0, 237, 32, 252, 177, 91, 106, 203, 190, 57, 74, 76, 88, 207,
    208, 239, 170, 251, 67, 77, 51, 133, 69, 249, 2, 127, 80, 60, 159, 168,
    81, 163, 64, 143, 146, 157, 56, 245, 188, 182, 218, 33, 16, 255, 243, 210,
    205, 12, 19, 236, 95, 151, 68, 23, 196, 167, 126, 61, 100, 93, 25, 115,
    96, 129, 79, 220, 34, 42, 144, 136, 70, 238, 184, 20, 222, 94, 11, 219,
    224, 50, 58, 10, 73, 6, 36, 92, 194, 211, 172, 98, 145, 149, 228, 121,
    231, 200, 55, 109, 141, 213, 78, 169, 108, 86, 244, 234, 101, 122, 174, 8,
    186, 120, 37, 46, 28, 166, 180, 198, 232, 221, 116, 31, 75, 189, 139, 138,
    112, 62, 181, 102, 72, 3, 246, 14, 97, 53, 87, 185, 134, 193, 29, 158,
    225, 248, 152, 17, 105, 217, 142, 148, 155, 30, 135, 233, 206, 85, 40, 223,
    140, 161, 137, 13, 191, 230, 66, 104, 65, 153, 45, 15, 176, 84, 187, 22
  ]

def nth_u32(xs: +List<U32>, n: Nat) -> U32:
  match xs n:
    case Nil{} _:
      0
    case +h <> t 0n:
      h
    case h <> t 1n+p:
      nth_u32(t, p)

def sbox_0_2.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      99
    case False{}:
      124

def sbox_0_2(+b: U32) -> U32:
  sbox_0_2.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_2_4.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      119
    case False{}:
      123

def sbox_2_4(+b: U32) -> U32:
  sbox_2_4.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_0_4.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_0_2(b)
    case False{}:
      sbox_2_4(b)

def sbox_0_4(+b: U32) -> U32:
  sbox_0_4.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_4_6.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      242
    case False{}:
      107

def sbox_4_6(+b: U32) -> U32:
  sbox_4_6.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_6_8.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      111
    case False{}:
      197

def sbox_6_8(+b: U32) -> U32:
  sbox_6_8.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_4_8.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_4_6(b)
    case False{}:
      sbox_6_8(b)

def sbox_4_8(+b: U32) -> U32:
  sbox_4_8.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_0_8.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_0_4(b)
    case False{}:
      sbox_4_8(b)

def sbox_0_8(+b: U32) -> U32:
  sbox_0_8.go(U32.is_eq(U32.and(b, 4), 0), b)

def sbox_8_10.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      48
    case False{}:
      1

def sbox_8_10(+b: U32) -> U32:
  sbox_8_10.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_10_12.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      103
    case False{}:
      43

def sbox_10_12(+b: U32) -> U32:
  sbox_10_12.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_8_12.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_8_10(b)
    case False{}:
      sbox_10_12(b)

def sbox_8_12(+b: U32) -> U32:
  sbox_8_12.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_12_14.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      254
    case False{}:
      215

def sbox_12_14(+b: U32) -> U32:
  sbox_12_14.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_14_16.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      171
    case False{}:
      118

def sbox_14_16(+b: U32) -> U32:
  sbox_14_16.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_12_16.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_12_14(b)
    case False{}:
      sbox_14_16(b)

def sbox_12_16(+b: U32) -> U32:
  sbox_12_16.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_8_16.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_8_12(b)
    case False{}:
      sbox_12_16(b)

def sbox_8_16(+b: U32) -> U32:
  sbox_8_16.go(U32.is_eq(U32.and(b, 4), 0), b)

def sbox_0_16.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_0_8(b)
    case False{}:
      sbox_8_16(b)

def sbox_0_16(+b: U32) -> U32:
  sbox_0_16.go(U32.is_eq(U32.and(b, 8), 0), b)

def sbox_16_18.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      202
    case False{}:
      130

def sbox_16_18(+b: U32) -> U32:
  sbox_16_18.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_18_20.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      201
    case False{}:
      125

def sbox_18_20(+b: U32) -> U32:
  sbox_18_20.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_16_20.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_16_18(b)
    case False{}:
      sbox_18_20(b)

def sbox_16_20(+b: U32) -> U32:
  sbox_16_20.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_20_22.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      250
    case False{}:
      89

def sbox_20_22(+b: U32) -> U32:
  sbox_20_22.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_22_24.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      71
    case False{}:
      240

def sbox_22_24(+b: U32) -> U32:
  sbox_22_24.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_20_24.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_20_22(b)
    case False{}:
      sbox_22_24(b)

def sbox_20_24(+b: U32) -> U32:
  sbox_20_24.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_16_24.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_16_20(b)
    case False{}:
      sbox_20_24(b)

def sbox_16_24(+b: U32) -> U32:
  sbox_16_24.go(U32.is_eq(U32.and(b, 4), 0), b)

def sbox_24_26.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      173
    case False{}:
      212

def sbox_24_26(+b: U32) -> U32:
  sbox_24_26.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_26_28.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      162
    case False{}:
      175

def sbox_26_28(+b: U32) -> U32:
  sbox_26_28.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_24_28.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_24_26(b)
    case False{}:
      sbox_26_28(b)

def sbox_24_28(+b: U32) -> U32:
  sbox_24_28.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_28_30.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      156
    case False{}:
      164

def sbox_28_30(+b: U32) -> U32:
  sbox_28_30.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_30_32.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      114
    case False{}:
      192

def sbox_30_32(+b: U32) -> U32:
  sbox_30_32.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_28_32.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_28_30(b)
    case False{}:
      sbox_30_32(b)

def sbox_28_32(+b: U32) -> U32:
  sbox_28_32.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_24_32.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_24_28(b)
    case False{}:
      sbox_28_32(b)

def sbox_24_32(+b: U32) -> U32:
  sbox_24_32.go(U32.is_eq(U32.and(b, 4), 0), b)

def sbox_16_32.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_16_24(b)
    case False{}:
      sbox_24_32(b)

def sbox_16_32(+b: U32) -> U32:
  sbox_16_32.go(U32.is_eq(U32.and(b, 8), 0), b)

def sbox_0_32.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_0_16(b)
    case False{}:
      sbox_16_32(b)

def sbox_0_32(+b: U32) -> U32:
  sbox_0_32.go(U32.is_eq(U32.and(b, 16), 0), b)

def sbox_32_34.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      183
    case False{}:
      253

def sbox_32_34(+b: U32) -> U32:
  sbox_32_34.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_34_36.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      147
    case False{}:
      38

def sbox_34_36(+b: U32) -> U32:
  sbox_34_36.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_32_36.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_32_34(b)
    case False{}:
      sbox_34_36(b)

def sbox_32_36(+b: U32) -> U32:
  sbox_32_36.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_36_38.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      54
    case False{}:
      63

def sbox_36_38(+b: U32) -> U32:
  sbox_36_38.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_38_40.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      247
    case False{}:
      204

def sbox_38_40(+b: U32) -> U32:
  sbox_38_40.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_36_40.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_36_38(b)
    case False{}:
      sbox_38_40(b)

def sbox_36_40(+b: U32) -> U32:
  sbox_36_40.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_32_40.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_32_36(b)
    case False{}:
      sbox_36_40(b)

def sbox_32_40(+b: U32) -> U32:
  sbox_32_40.go(U32.is_eq(U32.and(b, 4), 0), b)

def sbox_40_42.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      52
    case False{}:
      165

def sbox_40_42(+b: U32) -> U32:
  sbox_40_42.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_42_44.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      229
    case False{}:
      241

def sbox_42_44(+b: U32) -> U32:
  sbox_42_44.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_40_44.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_40_42(b)
    case False{}:
      sbox_42_44(b)

def sbox_40_44(+b: U32) -> U32:
  sbox_40_44.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_44_46.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      113
    case False{}:
      216

def sbox_44_46(+b: U32) -> U32:
  sbox_44_46.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_46_48.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      49
    case False{}:
      21

def sbox_46_48(+b: U32) -> U32:
  sbox_46_48.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_44_48.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_44_46(b)
    case False{}:
      sbox_46_48(b)

def sbox_44_48(+b: U32) -> U32:
  sbox_44_48.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_40_48.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_40_44(b)
    case False{}:
      sbox_44_48(b)

def sbox_40_48(+b: U32) -> U32:
  sbox_40_48.go(U32.is_eq(U32.and(b, 4), 0), b)

def sbox_32_48.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_32_40(b)
    case False{}:
      sbox_40_48(b)

def sbox_32_48(+b: U32) -> U32:
  sbox_32_48.go(U32.is_eq(U32.and(b, 8), 0), b)

def sbox_48_50.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      4
    case False{}:
      199

def sbox_48_50(+b: U32) -> U32:
  sbox_48_50.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_50_52.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      35
    case False{}:
      195

def sbox_50_52(+b: U32) -> U32:
  sbox_50_52.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_48_52.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_48_50(b)
    case False{}:
      sbox_50_52(b)

def sbox_48_52(+b: U32) -> U32:
  sbox_48_52.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_52_54.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      24
    case False{}:
      150

def sbox_52_54(+b: U32) -> U32:
  sbox_52_54.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_54_56.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      5
    case False{}:
      154

def sbox_54_56(+b: U32) -> U32:
  sbox_54_56.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_52_56.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_52_54(b)
    case False{}:
      sbox_54_56(b)

def sbox_52_56(+b: U32) -> U32:
  sbox_52_56.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_48_56.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_48_52(b)
    case False{}:
      sbox_52_56(b)

def sbox_48_56(+b: U32) -> U32:
  sbox_48_56.go(U32.is_eq(U32.and(b, 4), 0), b)

def sbox_56_58.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      7
    case False{}:
      18

def sbox_56_58(+b: U32) -> U32:
  sbox_56_58.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_58_60.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      128
    case False{}:
      226

def sbox_58_60(+b: U32) -> U32:
  sbox_58_60.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_56_60.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_56_58(b)
    case False{}:
      sbox_58_60(b)

def sbox_56_60(+b: U32) -> U32:
  sbox_56_60.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_60_62.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      235
    case False{}:
      39

def sbox_60_62(+b: U32) -> U32:
  sbox_60_62.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_62_64.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      178
    case False{}:
      117

def sbox_62_64(+b: U32) -> U32:
  sbox_62_64.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_60_64.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_60_62(b)
    case False{}:
      sbox_62_64(b)

def sbox_60_64(+b: U32) -> U32:
  sbox_60_64.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_56_64.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_56_60(b)
    case False{}:
      sbox_60_64(b)

def sbox_56_64(+b: U32) -> U32:
  sbox_56_64.go(U32.is_eq(U32.and(b, 4), 0), b)

def sbox_48_64.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_48_56(b)
    case False{}:
      sbox_56_64(b)

def sbox_48_64(+b: U32) -> U32:
  sbox_48_64.go(U32.is_eq(U32.and(b, 8), 0), b)

def sbox_32_64.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_32_48(b)
    case False{}:
      sbox_48_64(b)

def sbox_32_64(+b: U32) -> U32:
  sbox_32_64.go(U32.is_eq(U32.and(b, 16), 0), b)

def sbox_0_64.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_0_32(b)
    case False{}:
      sbox_32_64(b)

def sbox_0_64(+b: U32) -> U32:
  sbox_0_64.go(U32.is_eq(U32.and(b, 32), 0), b)

def sbox_64_66.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      9
    case False{}:
      131

def sbox_64_66(+b: U32) -> U32:
  sbox_64_66.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_66_68.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      44
    case False{}:
      26

def sbox_66_68(+b: U32) -> U32:
  sbox_66_68.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_64_68.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_64_66(b)
    case False{}:
      sbox_66_68(b)

def sbox_64_68(+b: U32) -> U32:
  sbox_64_68.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_68_70.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      27
    case False{}:
      110

def sbox_68_70(+b: U32) -> U32:
  sbox_68_70.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_70_72.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      90
    case False{}:
      160

def sbox_70_72(+b: U32) -> U32:
  sbox_70_72.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_68_72.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_68_70(b)
    case False{}:
      sbox_70_72(b)

def sbox_68_72(+b: U32) -> U32:
  sbox_68_72.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_64_72.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_64_68(b)
    case False{}:
      sbox_68_72(b)

def sbox_64_72(+b: U32) -> U32:
  sbox_64_72.go(U32.is_eq(U32.and(b, 4), 0), b)

def sbox_72_74.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      82
    case False{}:
      59

def sbox_72_74(+b: U32) -> U32:
  sbox_72_74.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_74_76.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      214
    case False{}:
      179

def sbox_74_76(+b: U32) -> U32:
  sbox_74_76.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_72_76.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_72_74(b)
    case False{}:
      sbox_74_76(b)

def sbox_72_76(+b: U32) -> U32:
  sbox_72_76.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_76_78.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      41
    case False{}:
      227

def sbox_76_78(+b: U32) -> U32:
  sbox_76_78.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_78_80.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      47
    case False{}:
      132

def sbox_78_80(+b: U32) -> U32:
  sbox_78_80.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_76_80.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_76_78(b)
    case False{}:
      sbox_78_80(b)

def sbox_76_80(+b: U32) -> U32:
  sbox_76_80.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_72_80.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_72_76(b)
    case False{}:
      sbox_76_80(b)

def sbox_72_80(+b: U32) -> U32:
  sbox_72_80.go(U32.is_eq(U32.and(b, 4), 0), b)

def sbox_64_80.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_64_72(b)
    case False{}:
      sbox_72_80(b)

def sbox_64_80(+b: U32) -> U32:
  sbox_64_80.go(U32.is_eq(U32.and(b, 8), 0), b)

def sbox_80_82.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      83
    case False{}:
      209

def sbox_80_82(+b: U32) -> U32:
  sbox_80_82.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_82_84.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      0
    case False{}:
      237

def sbox_82_84(+b: U32) -> U32:
  sbox_82_84.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_80_84.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_80_82(b)
    case False{}:
      sbox_82_84(b)

def sbox_80_84(+b: U32) -> U32:
  sbox_80_84.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_84_86.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      32
    case False{}:
      252

def sbox_84_86(+b: U32) -> U32:
  sbox_84_86.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_86_88.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      177
    case False{}:
      91

def sbox_86_88(+b: U32) -> U32:
  sbox_86_88.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_84_88.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_84_86(b)
    case False{}:
      sbox_86_88(b)

def sbox_84_88(+b: U32) -> U32:
  sbox_84_88.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_80_88.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_80_84(b)
    case False{}:
      sbox_84_88(b)

def sbox_80_88(+b: U32) -> U32:
  sbox_80_88.go(U32.is_eq(U32.and(b, 4), 0), b)

def sbox_88_90.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      106
    case False{}:
      203

def sbox_88_90(+b: U32) -> U32:
  sbox_88_90.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_90_92.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      190
    case False{}:
      57

def sbox_90_92(+b: U32) -> U32:
  sbox_90_92.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_88_92.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_88_90(b)
    case False{}:
      sbox_90_92(b)

def sbox_88_92(+b: U32) -> U32:
  sbox_88_92.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_92_94.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      74
    case False{}:
      76

def sbox_92_94(+b: U32) -> U32:
  sbox_92_94.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_94_96.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      88
    case False{}:
      207

def sbox_94_96(+b: U32) -> U32:
  sbox_94_96.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_92_96.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_92_94(b)
    case False{}:
      sbox_94_96(b)

def sbox_92_96(+b: U32) -> U32:
  sbox_92_96.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_88_96.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_88_92(b)
    case False{}:
      sbox_92_96(b)

def sbox_88_96(+b: U32) -> U32:
  sbox_88_96.go(U32.is_eq(U32.and(b, 4), 0), b)

def sbox_80_96.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_80_88(b)
    case False{}:
      sbox_88_96(b)

def sbox_80_96(+b: U32) -> U32:
  sbox_80_96.go(U32.is_eq(U32.and(b, 8), 0), b)

def sbox_64_96.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_64_80(b)
    case False{}:
      sbox_80_96(b)

def sbox_64_96(+b: U32) -> U32:
  sbox_64_96.go(U32.is_eq(U32.and(b, 16), 0), b)

def sbox_96_98.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      208
    case False{}:
      239

def sbox_96_98(+b: U32) -> U32:
  sbox_96_98.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_98_100.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      170
    case False{}:
      251

def sbox_98_100(+b: U32) -> U32:
  sbox_98_100.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_96_100.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_96_98(b)
    case False{}:
      sbox_98_100(b)

def sbox_96_100(+b: U32) -> U32:
  sbox_96_100.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_100_102.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      67
    case False{}:
      77

def sbox_100_102(+b: U32) -> U32:
  sbox_100_102.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_102_104.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      51
    case False{}:
      133

def sbox_102_104(+b: U32) -> U32:
  sbox_102_104.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_100_104.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_100_102(b)
    case False{}:
      sbox_102_104(b)

def sbox_100_104(+b: U32) -> U32:
  sbox_100_104.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_96_104.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_96_100(b)
    case False{}:
      sbox_100_104(b)

def sbox_96_104(+b: U32) -> U32:
  sbox_96_104.go(U32.is_eq(U32.and(b, 4), 0), b)

def sbox_104_106.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      69
    case False{}:
      249

def sbox_104_106(+b: U32) -> U32:
  sbox_104_106.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_106_108.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      2
    case False{}:
      127

def sbox_106_108(+b: U32) -> U32:
  sbox_106_108.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_104_108.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_104_106(b)
    case False{}:
      sbox_106_108(b)

def sbox_104_108(+b: U32) -> U32:
  sbox_104_108.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_108_110.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      80
    case False{}:
      60

def sbox_108_110(+b: U32) -> U32:
  sbox_108_110.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_110_112.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      159
    case False{}:
      168

def sbox_110_112(+b: U32) -> U32:
  sbox_110_112.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_108_112.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_108_110(b)
    case False{}:
      sbox_110_112(b)

def sbox_108_112(+b: U32) -> U32:
  sbox_108_112.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_104_112.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_104_108(b)
    case False{}:
      sbox_108_112(b)

def sbox_104_112(+b: U32) -> U32:
  sbox_104_112.go(U32.is_eq(U32.and(b, 4), 0), b)

def sbox_96_112.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_96_104(b)
    case False{}:
      sbox_104_112(b)

def sbox_96_112(+b: U32) -> U32:
  sbox_96_112.go(U32.is_eq(U32.and(b, 8), 0), b)

def sbox_112_114.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      81
    case False{}:
      163

def sbox_112_114(+b: U32) -> U32:
  sbox_112_114.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_114_116.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      64
    case False{}:
      143

def sbox_114_116(+b: U32) -> U32:
  sbox_114_116.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_112_116.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_112_114(b)
    case False{}:
      sbox_114_116(b)

def sbox_112_116(+b: U32) -> U32:
  sbox_112_116.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_116_118.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      146
    case False{}:
      157

def sbox_116_118(+b: U32) -> U32:
  sbox_116_118.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_118_120.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      56
    case False{}:
      245

def sbox_118_120(+b: U32) -> U32:
  sbox_118_120.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_116_120.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_116_118(b)
    case False{}:
      sbox_118_120(b)

def sbox_116_120(+b: U32) -> U32:
  sbox_116_120.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_112_120.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_112_116(b)
    case False{}:
      sbox_116_120(b)

def sbox_112_120(+b: U32) -> U32:
  sbox_112_120.go(U32.is_eq(U32.and(b, 4), 0), b)

def sbox_120_122.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      188
    case False{}:
      182

def sbox_120_122(+b: U32) -> U32:
  sbox_120_122.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_122_124.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      218
    case False{}:
      33

def sbox_122_124(+b: U32) -> U32:
  sbox_122_124.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_120_124.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_120_122(b)
    case False{}:
      sbox_122_124(b)

def sbox_120_124(+b: U32) -> U32:
  sbox_120_124.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_124_126.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      16
    case False{}:
      255

def sbox_124_126(+b: U32) -> U32:
  sbox_124_126.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_126_128.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      243
    case False{}:
      210

def sbox_126_128(+b: U32) -> U32:
  sbox_126_128.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_124_128.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_124_126(b)
    case False{}:
      sbox_126_128(b)

def sbox_124_128(+b: U32) -> U32:
  sbox_124_128.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_120_128.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_120_124(b)
    case False{}:
      sbox_124_128(b)

def sbox_120_128(+b: U32) -> U32:
  sbox_120_128.go(U32.is_eq(U32.and(b, 4), 0), b)

def sbox_112_128.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_112_120(b)
    case False{}:
      sbox_120_128(b)

def sbox_112_128(+b: U32) -> U32:
  sbox_112_128.go(U32.is_eq(U32.and(b, 8), 0), b)

def sbox_96_128.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_96_112(b)
    case False{}:
      sbox_112_128(b)

def sbox_96_128(+b: U32) -> U32:
  sbox_96_128.go(U32.is_eq(U32.and(b, 16), 0), b)

def sbox_64_128.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_64_96(b)
    case False{}:
      sbox_96_128(b)

def sbox_64_128(+b: U32) -> U32:
  sbox_64_128.go(U32.is_eq(U32.and(b, 32), 0), b)

def sbox_0_128.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_0_64(b)
    case False{}:
      sbox_64_128(b)

def sbox_0_128(+b: U32) -> U32:
  sbox_0_128.go(U32.is_eq(U32.and(b, 64), 0), b)

def sbox_128_130.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      205
    case False{}:
      12

def sbox_128_130(+b: U32) -> U32:
  sbox_128_130.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_130_132.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      19
    case False{}:
      236

def sbox_130_132(+b: U32) -> U32:
  sbox_130_132.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_128_132.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_128_130(b)
    case False{}:
      sbox_130_132(b)

def sbox_128_132(+b: U32) -> U32:
  sbox_128_132.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_132_134.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      95
    case False{}:
      151

def sbox_132_134(+b: U32) -> U32:
  sbox_132_134.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_134_136.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      68
    case False{}:
      23

def sbox_134_136(+b: U32) -> U32:
  sbox_134_136.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_132_136.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_132_134(b)
    case False{}:
      sbox_134_136(b)

def sbox_132_136(+b: U32) -> U32:
  sbox_132_136.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_128_136.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_128_132(b)
    case False{}:
      sbox_132_136(b)

def sbox_128_136(+b: U32) -> U32:
  sbox_128_136.go(U32.is_eq(U32.and(b, 4), 0), b)

def sbox_136_138.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      196
    case False{}:
      167

def sbox_136_138(+b: U32) -> U32:
  sbox_136_138.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_138_140.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      126
    case False{}:
      61

def sbox_138_140(+b: U32) -> U32:
  sbox_138_140.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_136_140.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_136_138(b)
    case False{}:
      sbox_138_140(b)

def sbox_136_140(+b: U32) -> U32:
  sbox_136_140.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_140_142.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      100
    case False{}:
      93

def sbox_140_142(+b: U32) -> U32:
  sbox_140_142.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_142_144.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      25
    case False{}:
      115

def sbox_142_144(+b: U32) -> U32:
  sbox_142_144.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_140_144.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_140_142(b)
    case False{}:
      sbox_142_144(b)

def sbox_140_144(+b: U32) -> U32:
  sbox_140_144.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_136_144.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_136_140(b)
    case False{}:
      sbox_140_144(b)

def sbox_136_144(+b: U32) -> U32:
  sbox_136_144.go(U32.is_eq(U32.and(b, 4), 0), b)

def sbox_128_144.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_128_136(b)
    case False{}:
      sbox_136_144(b)

def sbox_128_144(+b: U32) -> U32:
  sbox_128_144.go(U32.is_eq(U32.and(b, 8), 0), b)

def sbox_144_146.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      96
    case False{}:
      129

def sbox_144_146(+b: U32) -> U32:
  sbox_144_146.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_146_148.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      79
    case False{}:
      220

def sbox_146_148(+b: U32) -> U32:
  sbox_146_148.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_144_148.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_144_146(b)
    case False{}:
      sbox_146_148(b)

def sbox_144_148(+b: U32) -> U32:
  sbox_144_148.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_148_150.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      34
    case False{}:
      42

def sbox_148_150(+b: U32) -> U32:
  sbox_148_150.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_150_152.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      144
    case False{}:
      136

def sbox_150_152(+b: U32) -> U32:
  sbox_150_152.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_148_152.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_148_150(b)
    case False{}:
      sbox_150_152(b)

def sbox_148_152(+b: U32) -> U32:
  sbox_148_152.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_144_152.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_144_148(b)
    case False{}:
      sbox_148_152(b)

def sbox_144_152(+b: U32) -> U32:
  sbox_144_152.go(U32.is_eq(U32.and(b, 4), 0), b)

def sbox_152_154.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      70
    case False{}:
      238

def sbox_152_154(+b: U32) -> U32:
  sbox_152_154.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_154_156.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      184
    case False{}:
      20

def sbox_154_156(+b: U32) -> U32:
  sbox_154_156.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_152_156.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_152_154(b)
    case False{}:
      sbox_154_156(b)

def sbox_152_156(+b: U32) -> U32:
  sbox_152_156.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_156_158.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      222
    case False{}:
      94

def sbox_156_158(+b: U32) -> U32:
  sbox_156_158.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_158_160.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      11
    case False{}:
      219

def sbox_158_160(+b: U32) -> U32:
  sbox_158_160.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_156_160.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_156_158(b)
    case False{}:
      sbox_158_160(b)

def sbox_156_160(+b: U32) -> U32:
  sbox_156_160.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_152_160.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_152_156(b)
    case False{}:
      sbox_156_160(b)

def sbox_152_160(+b: U32) -> U32:
  sbox_152_160.go(U32.is_eq(U32.and(b, 4), 0), b)

def sbox_144_160.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_144_152(b)
    case False{}:
      sbox_152_160(b)

def sbox_144_160(+b: U32) -> U32:
  sbox_144_160.go(U32.is_eq(U32.and(b, 8), 0), b)

def sbox_128_160.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_128_144(b)
    case False{}:
      sbox_144_160(b)

def sbox_128_160(+b: U32) -> U32:
  sbox_128_160.go(U32.is_eq(U32.and(b, 16), 0), b)

def sbox_160_162.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      224
    case False{}:
      50

def sbox_160_162(+b: U32) -> U32:
  sbox_160_162.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_162_164.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      58
    case False{}:
      10

def sbox_162_164(+b: U32) -> U32:
  sbox_162_164.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_160_164.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_160_162(b)
    case False{}:
      sbox_162_164(b)

def sbox_160_164(+b: U32) -> U32:
  sbox_160_164.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_164_166.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      73
    case False{}:
      6

def sbox_164_166(+b: U32) -> U32:
  sbox_164_166.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_166_168.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      36
    case False{}:
      92

def sbox_166_168(+b: U32) -> U32:
  sbox_166_168.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_164_168.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_164_166(b)
    case False{}:
      sbox_166_168(b)

def sbox_164_168(+b: U32) -> U32:
  sbox_164_168.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_160_168.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_160_164(b)
    case False{}:
      sbox_164_168(b)

def sbox_160_168(+b: U32) -> U32:
  sbox_160_168.go(U32.is_eq(U32.and(b, 4), 0), b)

def sbox_168_170.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      194
    case False{}:
      211

def sbox_168_170(+b: U32) -> U32:
  sbox_168_170.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_170_172.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      172
    case False{}:
      98

def sbox_170_172(+b: U32) -> U32:
  sbox_170_172.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_168_172.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_168_170(b)
    case False{}:
      sbox_170_172(b)

def sbox_168_172(+b: U32) -> U32:
  sbox_168_172.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_172_174.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      145
    case False{}:
      149

def sbox_172_174(+b: U32) -> U32:
  sbox_172_174.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_174_176.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      228
    case False{}:
      121

def sbox_174_176(+b: U32) -> U32:
  sbox_174_176.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_172_176.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_172_174(b)
    case False{}:
      sbox_174_176(b)

def sbox_172_176(+b: U32) -> U32:
  sbox_172_176.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_168_176.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_168_172(b)
    case False{}:
      sbox_172_176(b)

def sbox_168_176(+b: U32) -> U32:
  sbox_168_176.go(U32.is_eq(U32.and(b, 4), 0), b)

def sbox_160_176.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_160_168(b)
    case False{}:
      sbox_168_176(b)

def sbox_160_176(+b: U32) -> U32:
  sbox_160_176.go(U32.is_eq(U32.and(b, 8), 0), b)

def sbox_176_178.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      231
    case False{}:
      200

def sbox_176_178(+b: U32) -> U32:
  sbox_176_178.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_178_180.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      55
    case False{}:
      109

def sbox_178_180(+b: U32) -> U32:
  sbox_178_180.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_176_180.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_176_178(b)
    case False{}:
      sbox_178_180(b)

def sbox_176_180(+b: U32) -> U32:
  sbox_176_180.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_180_182.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      141
    case False{}:
      213

def sbox_180_182(+b: U32) -> U32:
  sbox_180_182.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_182_184.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      78
    case False{}:
      169

def sbox_182_184(+b: U32) -> U32:
  sbox_182_184.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_180_184.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_180_182(b)
    case False{}:
      sbox_182_184(b)

def sbox_180_184(+b: U32) -> U32:
  sbox_180_184.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_176_184.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_176_180(b)
    case False{}:
      sbox_180_184(b)

def sbox_176_184(+b: U32) -> U32:
  sbox_176_184.go(U32.is_eq(U32.and(b, 4), 0), b)

def sbox_184_186.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      108
    case False{}:
      86

def sbox_184_186(+b: U32) -> U32:
  sbox_184_186.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_186_188.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      244
    case False{}:
      234

def sbox_186_188(+b: U32) -> U32:
  sbox_186_188.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_184_188.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_184_186(b)
    case False{}:
      sbox_186_188(b)

def sbox_184_188(+b: U32) -> U32:
  sbox_184_188.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_188_190.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      101
    case False{}:
      122

def sbox_188_190(+b: U32) -> U32:
  sbox_188_190.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_190_192.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      174
    case False{}:
      8

def sbox_190_192(+b: U32) -> U32:
  sbox_190_192.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_188_192.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_188_190(b)
    case False{}:
      sbox_190_192(b)

def sbox_188_192(+b: U32) -> U32:
  sbox_188_192.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_184_192.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_184_188(b)
    case False{}:
      sbox_188_192(b)

def sbox_184_192(+b: U32) -> U32:
  sbox_184_192.go(U32.is_eq(U32.and(b, 4), 0), b)

def sbox_176_192.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_176_184(b)
    case False{}:
      sbox_184_192(b)

def sbox_176_192(+b: U32) -> U32:
  sbox_176_192.go(U32.is_eq(U32.and(b, 8), 0), b)

def sbox_160_192.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_160_176(b)
    case False{}:
      sbox_176_192(b)

def sbox_160_192(+b: U32) -> U32:
  sbox_160_192.go(U32.is_eq(U32.and(b, 16), 0), b)

def sbox_128_192.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_128_160(b)
    case False{}:
      sbox_160_192(b)

def sbox_128_192(+b: U32) -> U32:
  sbox_128_192.go(U32.is_eq(U32.and(b, 32), 0), b)

def sbox_192_194.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      186
    case False{}:
      120

def sbox_192_194(+b: U32) -> U32:
  sbox_192_194.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_194_196.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      37
    case False{}:
      46

def sbox_194_196(+b: U32) -> U32:
  sbox_194_196.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_192_196.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_192_194(b)
    case False{}:
      sbox_194_196(b)

def sbox_192_196(+b: U32) -> U32:
  sbox_192_196.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_196_198.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      28
    case False{}:
      166

def sbox_196_198(+b: U32) -> U32:
  sbox_196_198.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_198_200.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      180
    case False{}:
      198

def sbox_198_200(+b: U32) -> U32:
  sbox_198_200.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_196_200.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_196_198(b)
    case False{}:
      sbox_198_200(b)

def sbox_196_200(+b: U32) -> U32:
  sbox_196_200.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_192_200.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_192_196(b)
    case False{}:
      sbox_196_200(b)

def sbox_192_200(+b: U32) -> U32:
  sbox_192_200.go(U32.is_eq(U32.and(b, 4), 0), b)

def sbox_200_202.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      232
    case False{}:
      221

def sbox_200_202(+b: U32) -> U32:
  sbox_200_202.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_202_204.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      116
    case False{}:
      31

def sbox_202_204(+b: U32) -> U32:
  sbox_202_204.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_200_204.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_200_202(b)
    case False{}:
      sbox_202_204(b)

def sbox_200_204(+b: U32) -> U32:
  sbox_200_204.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_204_206.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      75
    case False{}:
      189

def sbox_204_206(+b: U32) -> U32:
  sbox_204_206.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_206_208.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      139
    case False{}:
      138

def sbox_206_208(+b: U32) -> U32:
  sbox_206_208.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_204_208.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_204_206(b)
    case False{}:
      sbox_206_208(b)

def sbox_204_208(+b: U32) -> U32:
  sbox_204_208.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_200_208.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_200_204(b)
    case False{}:
      sbox_204_208(b)

def sbox_200_208(+b: U32) -> U32:
  sbox_200_208.go(U32.is_eq(U32.and(b, 4), 0), b)

def sbox_192_208.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_192_200(b)
    case False{}:
      sbox_200_208(b)

def sbox_192_208(+b: U32) -> U32:
  sbox_192_208.go(U32.is_eq(U32.and(b, 8), 0), b)

def sbox_208_210.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      112
    case False{}:
      62

def sbox_208_210(+b: U32) -> U32:
  sbox_208_210.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_210_212.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      181
    case False{}:
      102

def sbox_210_212(+b: U32) -> U32:
  sbox_210_212.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_208_212.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_208_210(b)
    case False{}:
      sbox_210_212(b)

def sbox_208_212(+b: U32) -> U32:
  sbox_208_212.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_212_214.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      72
    case False{}:
      3

def sbox_212_214(+b: U32) -> U32:
  sbox_212_214.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_214_216.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      246
    case False{}:
      14

def sbox_214_216(+b: U32) -> U32:
  sbox_214_216.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_212_216.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_212_214(b)
    case False{}:
      sbox_214_216(b)

def sbox_212_216(+b: U32) -> U32:
  sbox_212_216.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_208_216.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_208_212(b)
    case False{}:
      sbox_212_216(b)

def sbox_208_216(+b: U32) -> U32:
  sbox_208_216.go(U32.is_eq(U32.and(b, 4), 0), b)

def sbox_216_218.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      97
    case False{}:
      53

def sbox_216_218(+b: U32) -> U32:
  sbox_216_218.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_218_220.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      87
    case False{}:
      185

def sbox_218_220(+b: U32) -> U32:
  sbox_218_220.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_216_220.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_216_218(b)
    case False{}:
      sbox_218_220(b)

def sbox_216_220(+b: U32) -> U32:
  sbox_216_220.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_220_222.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      134
    case False{}:
      193

def sbox_220_222(+b: U32) -> U32:
  sbox_220_222.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_222_224.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      29
    case False{}:
      158

def sbox_222_224(+b: U32) -> U32:
  sbox_222_224.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_220_224.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_220_222(b)
    case False{}:
      sbox_222_224(b)

def sbox_220_224(+b: U32) -> U32:
  sbox_220_224.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_216_224.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_216_220(b)
    case False{}:
      sbox_220_224(b)

def sbox_216_224(+b: U32) -> U32:
  sbox_216_224.go(U32.is_eq(U32.and(b, 4), 0), b)

def sbox_208_224.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_208_216(b)
    case False{}:
      sbox_216_224(b)

def sbox_208_224(+b: U32) -> U32:
  sbox_208_224.go(U32.is_eq(U32.and(b, 8), 0), b)

def sbox_192_224.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_192_208(b)
    case False{}:
      sbox_208_224(b)

def sbox_192_224(+b: U32) -> U32:
  sbox_192_224.go(U32.is_eq(U32.and(b, 16), 0), b)

def sbox_224_226.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      225
    case False{}:
      248

def sbox_224_226(+b: U32) -> U32:
  sbox_224_226.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_226_228.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      152
    case False{}:
      17

def sbox_226_228(+b: U32) -> U32:
  sbox_226_228.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_224_228.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_224_226(b)
    case False{}:
      sbox_226_228(b)

def sbox_224_228(+b: U32) -> U32:
  sbox_224_228.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_228_230.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      105
    case False{}:
      217

def sbox_228_230(+b: U32) -> U32:
  sbox_228_230.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_230_232.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      142
    case False{}:
      148

def sbox_230_232(+b: U32) -> U32:
  sbox_230_232.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_228_232.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_228_230(b)
    case False{}:
      sbox_230_232(b)

def sbox_228_232(+b: U32) -> U32:
  sbox_228_232.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_224_232.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_224_228(b)
    case False{}:
      sbox_228_232(b)

def sbox_224_232(+b: U32) -> U32:
  sbox_224_232.go(U32.is_eq(U32.and(b, 4), 0), b)

def sbox_232_234.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      155
    case False{}:
      30

def sbox_232_234(+b: U32) -> U32:
  sbox_232_234.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_234_236.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      135
    case False{}:
      233

def sbox_234_236(+b: U32) -> U32:
  sbox_234_236.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_232_236.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_232_234(b)
    case False{}:
      sbox_234_236(b)

def sbox_232_236(+b: U32) -> U32:
  sbox_232_236.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_236_238.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      206
    case False{}:
      85

def sbox_236_238(+b: U32) -> U32:
  sbox_236_238.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_238_240.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      40
    case False{}:
      223

def sbox_238_240(+b: U32) -> U32:
  sbox_238_240.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_236_240.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_236_238(b)
    case False{}:
      sbox_238_240(b)

def sbox_236_240(+b: U32) -> U32:
  sbox_236_240.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_232_240.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_232_236(b)
    case False{}:
      sbox_236_240(b)

def sbox_232_240(+b: U32) -> U32:
  sbox_232_240.go(U32.is_eq(U32.and(b, 4), 0), b)

def sbox_224_240.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_224_232(b)
    case False{}:
      sbox_232_240(b)

def sbox_224_240(+b: U32) -> U32:
  sbox_224_240.go(U32.is_eq(U32.and(b, 8), 0), b)

def sbox_240_242.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      140
    case False{}:
      161

def sbox_240_242(+b: U32) -> U32:
  sbox_240_242.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_242_244.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      137
    case False{}:
      13

def sbox_242_244(+b: U32) -> U32:
  sbox_242_244.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_240_244.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_240_242(b)
    case False{}:
      sbox_242_244(b)

def sbox_240_244(+b: U32) -> U32:
  sbox_240_244.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_244_246.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      191
    case False{}:
      230

def sbox_244_246(+b: U32) -> U32:
  sbox_244_246.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_246_248.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      66
    case False{}:
      104

def sbox_246_248(+b: U32) -> U32:
  sbox_246_248.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_244_248.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_244_246(b)
    case False{}:
      sbox_246_248(b)

def sbox_244_248(+b: U32) -> U32:
  sbox_244_248.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_240_248.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_240_244(b)
    case False{}:
      sbox_244_248(b)

def sbox_240_248(+b: U32) -> U32:
  sbox_240_248.go(U32.is_eq(U32.and(b, 4), 0), b)

def sbox_248_250.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      65
    case False{}:
      153

def sbox_248_250(+b: U32) -> U32:
  sbox_248_250.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_250_252.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      45
    case False{}:
      15

def sbox_250_252(+b: U32) -> U32:
  sbox_250_252.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_248_252.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_248_250(b)
    case False{}:
      sbox_250_252(b)

def sbox_248_252(+b: U32) -> U32:
  sbox_248_252.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_252_254.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      176
    case False{}:
      84

def sbox_252_254(+b: U32) -> U32:
  sbox_252_254.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_254_256.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      187
    case False{}:
      22

def sbox_254_256(+b: U32) -> U32:
  sbox_254_256.go(U32.is_eq(U32.and(b, 1), 0), b)

def sbox_252_256.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_252_254(b)
    case False{}:
      sbox_254_256(b)

def sbox_252_256(+b: U32) -> U32:
  sbox_252_256.go(U32.is_eq(U32.and(b, 2), 0), b)

def sbox_248_256.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_248_252(b)
    case False{}:
      sbox_252_256(b)

def sbox_248_256(+b: U32) -> U32:
  sbox_248_256.go(U32.is_eq(U32.and(b, 4), 0), b)

def sbox_240_256.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_240_248(b)
    case False{}:
      sbox_248_256(b)

def sbox_240_256(+b: U32) -> U32:
  sbox_240_256.go(U32.is_eq(U32.and(b, 8), 0), b)

def sbox_224_256.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_224_240(b)
    case False{}:
      sbox_240_256(b)

def sbox_224_256(+b: U32) -> U32:
  sbox_224_256.go(U32.is_eq(U32.and(b, 16), 0), b)

def sbox_192_256.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_192_224(b)
    case False{}:
      sbox_224_256(b)

def sbox_192_256(+b: U32) -> U32:
  sbox_192_256.go(U32.is_eq(U32.and(b, 32), 0), b)

def sbox_128_256.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_128_192(b)
    case False{}:
      sbox_192_256(b)

def sbox_128_256(+b: U32) -> U32:
  sbox_128_256.go(U32.is_eq(U32.and(b, 64), 0), b)

def sbox_0_256.go(zero: Bool, +b: U32) -> U32:
  match zero:
    case True{}:
      sbox_0_128(b)
    case False{}:
      sbox_128_256(b)

def sbox_0_256(+b: U32) -> U32:
  sbox_0_256.go(U32.is_eq(U32.and(b, 128), 0), b)

def sbox(+b: U32) -> U32:
  sbox_0_256(b)

def word4(b0: U32, b1: U32, b2: U32, b3: U32) -> U32:
  U32.add(
    U32.add(U32.mul(b0, 16777216), U32.mul(b1, 65536)),
    U32.add(U32.mul(b2, 256), b3))

# Byte i of a word, i = 0 most significant.
def byte_at(+w: U32, i: Nat) -> U32:
  U32.and(U32.shrn(w, Nat.mul(Nat.sub(3n, i), 8n)), 255)

def sub_word(+w: U32) -> U32:
  word4(sbox(byte_at(w, 0n)), sbox(byte_at(w, 1n)), sbox(byte_at(w, 2n)), sbox(byte_at(w, 3n)))

def rot_word(+w: U32) -> U32:
  word4(byte_at(w, 1n), byte_at(w, 2n), byte_at(w, 3n), byte_at(w, 0n))

def rcon_byte(n: Nat) -> U32:
  nth_u32([0, 1, 2, 4, 8, 16, 32, 64, 128, 27, 54], n)

def xtime(+a: U32) -> U32:
  +hi = U32.and(U32.shrn(a, 7n), 1)
  +sh = U32.and(U32.shln(a, 1n), 255)
  U32.xor(sh, U32.mul(hi, 27))

def mul2(a: U32) -> U32:
  xtime(a)

def mul3(+a: U32) -> U32:
  U32.xor(xtime(a), a)

# ------------------------------------------------------------------------------
# AES state (four big-endian column words).
# ------------------------------------------------------------------------------

type St is Data:
  St{c0: U32, c1: U32, c2: U32, c3: U32}

def st_from_bytes(+bs: +List<U32>) -> St:
  match bs:
    case [b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15]:
      St{
        word4(b0, b1, b2, b3), word4(b4, b5, b6, b7),
        word4(b8, b9, b10, b11), word4(b12, b13, b14, b15)
      }
    case _:
      St{0, 0, 0, 0}

def put_u32_be(+x: U32) -> +List<U32>:
  [
    U32.and(U32.shrn(x, 24n), 255),
    U32.and(U32.shrn(x, 16n), 255),
    U32.and(U32.shrn(x, 8n), 255),
    U32.and(x, 255)
  ]

def st_to_bytes(st: St) -> +List<U32>:
  match st:
    case St{+c0, +c1, +c2, +c3}:
      List.append(&2, U32, put_u32_be(c0),
        List.append(&2, U32, put_u32_be(c1),
          List.append(&2, U32, put_u32_be(c2), put_u32_be(c3))))

def sub_bytes_st(st: St) -> St:
  match st:
    case St{+c0, +c1, +c2, +c3}:
      St{sub_word(c0), sub_word(c1), sub_word(c2), sub_word(c3)}

def shift_rows_st(st: St) -> St:
  match st:
    case St{+c0, +c1, +c2, +c3}:
      +a0 = byte_at(c0, 0n)
      +a1 = byte_at(c0, 1n)
      +a2 = byte_at(c0, 2n)
      +a3 = byte_at(c0, 3n)
      +b0 = byte_at(c1, 0n)
      +b1 = byte_at(c1, 1n)
      +b2 = byte_at(c1, 2n)
      +b3 = byte_at(c1, 3n)
      +c0r = byte_at(c2, 0n)
      +c1r = byte_at(c2, 1n)
      +c2r = byte_at(c2, 2n)
      +c3r = byte_at(c2, 3n)
      +d0 = byte_at(c3, 0n)
      +d1 = byte_at(c3, 1n)
      +d2 = byte_at(c3, 2n)
      +d3 = byte_at(c3, 3n)
      St{
        word4(a0, b1, c2r, d3),
        word4(b0, c1r, d2, a3),
        word4(c0r, d1, a2, b3),
        word4(d0, a1, b2, c3r)
      }

def mix_col(+x0: U32, +x1: U32, +x2: U32, +x3: U32) -> U32:
  word4(
    U32.xor(U32.xor(U32.xor(mul2(x0), mul3(x1)), x2), x3),
    U32.xor(U32.xor(U32.xor(x0, mul2(x1)), mul3(x2)), x3),
    U32.xor(U32.xor(U32.xor(x0, x1), mul2(x2)), mul3(x3)),
    U32.xor(U32.xor(U32.xor(mul3(x0), x1), x2), mul2(x3)))

def mix_columns_st(st: St) -> St:
  match st:
    case St{+c0, +c1, +c2, +c3}:
      St{
        mix_col(byte_at(c0, 0n), byte_at(c0, 1n), byte_at(c0, 2n), byte_at(c0, 3n)),
        mix_col(byte_at(c1, 0n), byte_at(c1, 1n), byte_at(c1, 2n), byte_at(c1, 3n)),
        mix_col(byte_at(c2, 0n), byte_at(c2, 1n), byte_at(c2, 2n), byte_at(c2, 3n)),
        mix_col(byte_at(c3, 0n), byte_at(c3, 1n), byte_at(c3, 2n), byte_at(c3, 3n))
      }

def add_round_key(st: St, +w: +List<U32>, +base: Nat) -> St:
  match st:
    case St{+c0, +c1, +c2, +c3}:
      St{
        U32.xor(c0, nth_u32(w, base)),
        U32.xor(c1, nth_u32(w, Nat.add(base, 1n))),
        U32.xor(c2, nth_u32(w, Nat.add(base, 2n))),
        U32.xor(c3, nth_u32(w, Nat.add(base, 3n)))
      }

# ------------------------------------------------------------------------------
# Key expansion.
# ------------------------------------------------------------------------------

def nk_of_len.is16(is16: Bool) -> Nat:
  match is16:
    case True{}:
      4n
    case False{}:
      0n

def nk_of_len.is24(is24: Bool, is16: Bool) -> Nat:
  match is24:
    case True{}:
      6n
    case False{}:
      nk_of_len.is16(is16)

def nk_of_len.is32(is32: Bool, is24: Bool, is16: Bool) -> Nat:
  match is32:
    case True{}:
      8n
    case False{}:
      nk_of_len.is24(is24, is16)

def nk_of_len(+L: Nat) -> Nat:
  nk_of_len.is32(Nat.is_eq(L, 32n), Nat.is_eq(L, 24n), Nat.is_eq(L, 16n))

def key_words.go(+bs: +List<U32>, acc: +List<U32>) -> +List<U32>:
  match bs:
    case +b0 <> +b1 <> +b2 <> +b3 <> rest:
      +w: U32 = word4(b0, b1, b2, b3)
      key_words.go(rest, List.append(&2, U32, acc, [w]))
    case _:
      acc

def key_expand.temp(is_zero: Bool, is_nk4: Bool, +last: U32, +rcon: U32) -> U32:
  match is_zero:
    case True{}:
      U32.xor(sub_word(rot_word(last)), rcon)
    case False{}:
      match is_nk4:
        case True{}:
          sub_word(last)
        case False{}:
          last

def key_expand.go(remaining: Nat, +i: Nat, +nk: Nat, +w: +List<U32>) -> +List<U32>:
  match remaining:
    case 0n:
      w
    case 1n+p:
      +last = nth_u32(w, Nat.sub(i, 1n))
      +prev = nth_u32(w, Nat.sub(i, nk))
      +iz = Nat.is_eq(Nat.mod(i, nk), 0n)
      +i4 = Nat.is_eq(Nat.mod(i, nk), 4n)
      +big = Nat.is_lt(6n, nk)
      +is_nk4 = big && i4
      +rc = U32.shln(rcon_byte(Nat.div(i, nk)), 24n)
      +temp = key_expand.temp(iz, is_nk4, last, rc)
      +nw = U32.xor(prev, temp)
      key_expand.go(p, Nat.add(i, 1n), nk, List.append(&2, U32, w, [nw]))

def key_schedule(+key: +List<U32>, +nk: Nat) -> +List<U32>:
  +init = key_words.go(key, Nil{})
  +rounds = Nat.add(nk, 6n)
  +total = Nat.mul(4n, Nat.add(rounds, 1n))
  key_expand.go(Nat.sub(total, nk), nk, nk, init)

# ------------------------------------------------------------------------------
# AES rounds and block encryption.
# ------------------------------------------------------------------------------

def aes_round.mix(do_mix: Bool, st: St) -> St:
  match do_mix:
    case True{}:
      mix_columns_st(st)
    case False{}:
      st

def aes_round(st: St, +w: +List<U32>, base: Nat, do_mix: Bool) -> St:
  +sr = shift_rows_st(sub_bytes_st(st))
  +mixed = aes_round.mix(do_mix, sr)
  add_round_key(mixed, w, base)

def aes_encrypt.go(remaining: Nat, +round: Nat, st: St, +w: +List<U32>, +rounds: Nat) -> St:
  match remaining:
    case 0n:
      st
    case 1n+p:
      +do_mix = Nat.is_lt(round, rounds)
      +base = Nat.mul(4n, round)
      +ns = aes_round(st, w, base, do_mix)
      aes_encrypt.go(p, Nat.add(round, 1n), ns, w, rounds)

def aes_encrypt_block_unchecked(+block: +List<U32>, +key: +List<U32>) -> +List<U32>:
  +nk = nk_of_len(List.length(&2, U32, key))
  +w = key_schedule(key, nk)
  +rounds = Nat.add(nk, 6n)
  +s0 = add_round_key(st_from_bytes(block), w, 0n)
  +fin = aes_encrypt.go(rounds, 1n, s0, w, rounds)
  st_to_bytes(fin)

# ------------------------------------------------------------------------------
# GCM byte-list helpers.
# ------------------------------------------------------------------------------

def zeros(n: Nat, acc: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      acc
    case 1n+p:
      zeros(p, 0 <> acc)

def zeros16() -> +List<U32>:
  zeros(16n, Nil{})

def zeros8() -> +List<U32>:
  zeros(8n, Nil{})

def be_n.go(k: Nat, +x: Nat, acc: +List<U32>) -> +List<U32>:
  match k:
    case 0n:
      acc
    case 1n+p:
      be_n.go(p, Nat.div(x, 256n), U32.from_nat(Nat.mod(x, 256n)) <> acc)

def be_n(k: Nat, x: Nat) -> +List<U32>:
  be_n.go(k, x, Nil{})

def xor_bytes(a: +List<U32>, b: +List<U32>) -> +List<U32>:
  match a b:
    case Nil{} _:
      Nil{}
    case _ Nil{}:
      Nil{}
    case +x <> xt +y <> yt:
      U32.xor(x, y) <> xor_bytes(xt, yt)

def xor_mask(a: +List<U32>, b: +List<U32>, +mask: U32) -> +List<U32>:
  match a b:
    case Nil{} _:
      Nil{}
    case _ Nil{}:
      Nil{}
    case +x <> xt +y <> yt:
      U32.xor(x, U32.and(y, mask)) <> xor_mask(xt, yt, mask)

def take_n.go(n: Nat, xs: +List<U32>, acc: +List<U32>) -> +List<U32>:
  match n xs:
    case 0n _:
      acc
    case _ Nil{}:
      acc
    case 1n+p +h <> t:
      take_n.go(p, t, List.append(&2, U32, acc, [h]))

def take_n(n: Nat, xs: +List<U32>) -> +List<U32>:
  take_n.go(n, xs, Nil{})

def drop_n.go(n: Nat, xs: +List<U32>) -> +List<U32>:
  match n xs:
    case 0n _:
      xs
    case _ Nil{}:
      Nil{}
    case 1n+p +h <> t:
      drop_n.go(p, t)

def drop_n(n: Nat, xs: +List<U32>) -> +List<U32>:
  drop_n.go(n, xs)

def pad16.pick(is_zero: Bool, r: Nat, +xs: +List<U32>) -> +List<U32>:
  match is_zero:
    case True{}:
      xs
    case False{}:
      List.append(&2, U32, xs, zeros(Nat.sub(16n, r), Nil{}))

def pad16(+xs: +List<U32>) -> +List<U32>:
  +L = List.length(&2, U32, xs)
  +r = Nat.mod(L, 16n)
  pad16.pick(Nat.is_eq(r, 0n), r, xs)

# ------------------------------------------------------------------------------
# GHASH over GF(2^128) (bit-reflected, R = 0xe1 || zeros).
# ------------------------------------------------------------------------------

def right_shift.go(+bs: +List<U32>, +carry: U32, acc: +List<U32>) -> +List<U32>:
  match bs:
    case Nil{}:
      acc
    case +b <> t:
      +out = U32.or(U32.shrn(b, 1n), U32.mul(carry, 128))
      right_shift.go(t, U32.and(b, 1), List.append(&2, U32, acc, [out]))

def gf_shift_reduce(+v: +List<U32>, +r: +List<U32>) -> +List<U32>:
  +lsb = U32.and(nth_u32(v, 15n), 1)
  +shifted = right_shift.go(v, 0, Nil{})
  +mask = U32.mul(lsb, 255)
  xor_mask(shifted, r, mask)

def bit_at(+x: +List<U32>, +bit: Nat) -> Bool:
  +byte = nth_u32(x, Nat.div(bit, 8n))
  +sh = Nat.sub(7n, Nat.mod(bit, 8n))
  +v = U32.and(U32.shrn(byte, sh), 1)
  U32.is_eq(v, 1)

def gf_mul.zstep(bit_set: Bool, +z: +List<U32>, +v: +List<U32>) -> +List<U32>:
  match bit_set:
    case True{}:
      xor_bytes(z, v)
    case False{}:
      z

def gf_mul.go(remaining: Nat, +i: Nat, +x: +List<U32>, +v: +List<U32>, +z: +List<U32>, +r: +List<U32>) -> +List<U32>:
  match remaining:
    case 0n:
      z
    case 1n+p:
      +bs = bit_at(x, i)
      +nz = gf_mul.zstep(bs, z, v)
      +nv = gf_shift_reduce(v, r)
      gf_mul.go(p, Nat.add(i, 1n), x, nv, nz, r)

def gf_mul(+x: +List<U32>, +y: +List<U32>) -> +List<U32>:
  +r: +List<U32> = [225, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
  gf_mul.go(128n, 0n, x, y, zeros16(), r)

def ghash.go(xs: +List<U32>, +h: +List<U32>, +z: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      z
    case +b0 <> +b1 <> +b2 <> +b3 <> +b4 <> +b5 <> +b6 <> +b7 <> +b8 <> +b9 <> +b10 <> +b11 <> +b12 <> +b13 <> +b14 <> +b15 <> rest:
      +blk = xor_bytes([b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15], z)
      +nz = gf_mul(blk, h)
      ghash.go(rest, h, nz)
    case _:
      z

def ghash(+xs: +List<U32>, +h: +List<U32>) -> +List<U32>:
  ghash.go(xs, h, zeros16())

# ------------------------------------------------------------------------------
# CTR and tag derivation.
# ------------------------------------------------------------------------------

def inc32.finish(+counter: +List<U32>, +prefix: +List<U32>, q: +List<U32>) -> +List<U32>:
  match q:
    case [b0, b1, b2, b3]:
      +x: U32 = (word4(b0, b1, b2, b3) + 1 : U32)
      List.append(&2, U32, prefix, put_u32_be(x))
    case _:
      counter

def inc32(+counter: +List<U32>) -> +List<U32>:
  +prefix = take_n(12n, counter)
  inc32.finish(counter, prefix, drop_n(12n, counter))

def gctr.go(input: +List<U32>, +counter: +List<U32>, +key: +List<U32>, acc: +List<U32>) -> +List<U32>:
  match input:
    case Nil{}:
      acc
    case +b0 <> +b1 <> +b2 <> +b3 <> +b4 <> +b5 <> +b6 <> +b7 <> +b8 <> +b9 <> +b10 <> +b11 <> +b12 <> +b13 <> +b14 <> +b15 <> rest:
      +ks = aes_encrypt_block_unchecked(counter, key)
      +out = xor_bytes([b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15], ks)
      +nc = inc32(counter)
      gctr.go(rest, nc, key, List.append(&2, U32, acc, out))
    case _:
      +ks = aes_encrypt_block_unchecked(counter, key)
      +out = xor_bytes(input, ks)
      List.append(&2, U32, acc, out)

def gctr(+input: +List<U32>, +counter: +List<U32>, +key: +List<U32>) -> +List<U32>:
  gctr.go(input, counter, key, Nil{})

def j0.pick(is12: Bool, +iv: +List<U32>, +h: +List<U32>, L: Nat) -> +List<U32>:
  match is12:
    case True{}:
      List.append(&2, U32, iv, [0, 0, 0, 1])
    case False{}:
      +s = List.append(&2, U32, pad16(iv),
        List.append(&2, U32, zeros8(), be_n(8n, Nat.mul(L, 8n))))
      ghash(s, h)

def j0(+iv: +List<U32>, +h: +List<U32>) -> +List<U32>:
  +L = List.length(&2, U32, iv)
  j0.pick(Nat.is_eq(L, 12n), iv, h, L)

def gcm_auth(+aad: +List<U32>, +ct: +List<U32>) -> +List<U32>:
  +la = List.length(&2, U32, aad)
  +lc = List.length(&2, U32, ct)
  List.append(&2, U32, pad16(aad),
    List.append(&2, U32, pad16(ct),
      List.append(&2, U32, be_n(8n, Nat.mul(la, 8n)), be_n(8n, Nat.mul(lc, 8n)))))

def gcm_tag(+key: +List<U32>, +h: +List<U32>, +j0b: +List<U32>, +auth: +List<U32>) -> +List<U32>:
  +s = ghash(auth, h)
  gctr(s, j0b, key)

# ------------------------------------------------------------------------------
# Authenticated primitive with typed failure.
# ------------------------------------------------------------------------------

# The legacy block entry returns the empty list for invalid input.
def aes_encrypt_block.gate(valid: Bool, +block: +List<U32>, +key: +List<U32>) -> +List<U32>:
  match valid:
    case True{}:
      aes_encrypt_block_unchecked(block, key)
    case False{}:
      Nil{}

def aes_encrypt_block(+block: +List<U32>, +key: +List<U32>) -> +List<U32>:
  aes_encrypt_block.gate(Validated.bytes_ok(block) && Validated.bytes_ok(key), block, key)

type GcmError is Data:
  BadKeyLength{}
  EmptyIV{}
  BadTagLength{}
  AuthenticationFailed{}
  BadByte{}

type GcmBundle is Data:
  GcmBundle{ciphertext: +List<U32>, tag: +List<U32>}

def tag_diff.go(+a: +List<U32>, +b: +List<U32>, +diff: U32) -> U32:
  match a b:
    case Nil{} _:
      diff
    case _ Nil{}:
      diff
    case +x <> xt +y <> yt:
      tag_diff.go(xt, yt, U32.or(diff, U32.xor(x, y)))

def tag_diff(+a: +List<U32>, +b: +List<U32>) -> U32:
  tag_diff.go(a, b, 0)

def aes_gcm_encrypt.check_iv(iv_empty: Bool, +pt: +List<U32>, +iv: +List<U32>, +key: +List<U32>, +aad: +List<U32>) -> Result<&2, &2, GcmError, GcmBundle>:
  match iv_empty:
    case True{}:
      Fail{EmptyIV{}}
    case False{}:
      +h = aes_encrypt_block_unchecked(zeros16(), key)
      +j0b = j0(iv, h)
      +ct = gctr(pt, inc32(j0b), key)
      +tag = gcm_tag(key, h, j0b, gcm_auth(aad, ct))
      Done{GcmBundle{ct, tag}}

def aes_gcm_encrypt.check_key(bad: Bool, +pt: +List<U32>, +iv: +List<U32>, +key: +List<U32>, +aad: +List<U32>) -> Result<&2, &2, GcmError, GcmBundle>:
  match bad:
    case True{}:
      Fail{BadKeyLength{}}
    case False{}:
      +ivlen = List.length(&2, U32, iv)
      aes_gcm_encrypt.check_iv(Nat.is_eq(ivlen, 0n), pt, iv, key, aad)

def aes_gcm_encrypt.check_bytes(ok: Bool, +pt: +List<U32>, +iv: +List<U32>, +key: +List<U32>, +aad: +List<U32>) -> Result<&2, &2, GcmError, GcmBundle>:
  match ok:
    case False{}:
      Fail{BadByte{}}
    case True{}:
      +nk = nk_of_len(List.length(&2, U32, key))
      aes_gcm_encrypt.check_key(Nat.is_eq(nk, 0n), pt, iv, key, aad)

def aes_gcm_encrypt(+pt: +List<U32>, +iv: +List<U32>, +key: +List<U32>, +aad: +List<U32>) -> Result<&2, &2, GcmError, GcmBundle>:
  aes_gcm_encrypt.check_bytes(Validated.bytes_ok(pt) && Validated.bytes_ok(iv) &&
                              Validated.bytes_ok(key) && Validated.bytes_ok(aad), pt, iv, key, aad)

def aes_gcm_decrypt.release(ok: Bool, +ct: +List<U32>, +j0b: +List<U32>, +key: +List<U32>) -> Result<&2, &2, GcmError, +List<U32>>:
  match ok:
    case True{}:
      Done{gctr(ct, inc32(j0b), key)}
    case False{}:
      Fail{AuthenticationFailed{}}

def aes_gcm_decrypt.check_tag_length(ok: Bool, +ct: +List<U32>, +tag: +List<U32>, +iv: +List<U32>, +key: +List<U32>, +aad: +List<U32>) -> Result<&2, &2, GcmError, +List<U32>>:
  match ok:
    case True{}:
      +h = aes_encrypt_block_unchecked(zeros16(), key)
      +j0b = j0(iv, h)
      +expected = gcm_tag(key, h, j0b, gcm_auth(aad, ct))
      aes_gcm_decrypt.release(U32.is_eq(tag_diff(tag, expected), 0), ct, j0b, key)
    case False{}:
      Fail{BadTagLength{}}

def aes_gcm_decrypt.check_iv(bad_iv: Bool, +ct: +List<U32>, +tag: +List<U32>, +iv: +List<U32>, +key: +List<U32>, +aad: +List<U32>) -> Result<&2, &2, GcmError, +List<U32>>:
  match bad_iv:
    case True{}:
      Fail{EmptyIV{}}
    case False{}:
      aes_gcm_decrypt.check_tag_length(
        Validated.count_at_least(16n, tag) && Validated.rest_is_nil(Validated.drop_n(16n, tag)),
        ct, tag, iv, key, aad)

def aes_gcm_decrypt.check_key(bad_key: Bool, +ct: +List<U32>, +tag: +List<U32>, +iv: +List<U32>, +key: +List<U32>, +aad: +List<U32>) -> Result<&2, &2, GcmError, +List<U32>>:
  match bad_key:
    case True{}:
      Fail{BadKeyLength{}}
    case False{}:
      +ivlen = List.length(&2, U32, iv)
      aes_gcm_decrypt.check_iv(Nat.is_eq(ivlen, 0n), ct, tag, iv, key, aad)

def aes_gcm_decrypt.check_bytes(ok: Bool, +ct: +List<U32>, +tag: +List<U32>, +iv: +List<U32>, +key: +List<U32>, +aad: +List<U32>) -> Result<&2, &2, GcmError, +List<U32>>:
  match ok:
    case False{}:
      Fail{BadByte{}}
    case True{}:
      +nk = nk_of_len(List.length(&2, U32, key))
      aes_gcm_decrypt.check_key(Nat.is_eq(nk, 0n), ct, tag, iv, key, aad)

def aes_gcm_decrypt(+ct: +List<U32>, +tag: +List<U32>, +iv: +List<U32>, +key: +List<U32>, +aad: +List<U32>) -> Result<&2, &2, GcmError, +List<U32>>:
  aes_gcm_decrypt.check_bytes(Validated.bytes_ok(ct) && Validated.bytes_ok(tag) &&
                              Validated.bytes_ok(iv) && Validated.bytes_ok(key) &&
                              Validated.bytes_ok(aad), ct, tag, iv, key, aad)
