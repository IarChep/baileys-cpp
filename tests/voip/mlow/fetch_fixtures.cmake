# MLow test corpus: whatsapp-rust wacore/src/voip/mlow/testdata @ 0d1373a8
# (WASM-oracle fixtures, see PROVENANCE.md there), each file pinned by SHA-256.
# Included from tests/voip/mlow/CMakeLists.txt, fills MLOW_FIXTURE_DIR.
# BAILEYS_MLOW_FIXTURES_DIR: take the files from a local copy instead of the network.
set(_mlow_rev 0d1373a8f06e0dfa72f3ea1c4c33abae9fd21d61)
set(_mlow_base https://raw.githubusercontent.com/oxidezap/whatsapp-rust/${_mlow_rev}/wacore/src/voip/mlow/testdata)
set(_mlow_files
  .gitignore aff0821a42d84bf798f54d359e5b4ef49f552da6b1ef0675da4164a89dae2881
  PROVENANCE.md 7f4597b4f3886d649f27a0cfc6e5eae2117b48cf90ef29f01ba610e24b2d334e
  README.md 6261e485e5a25914f97b8e10e447bbc6531fa2dc7644bb9feee7838d0cb7a27e
  cc_seed.bin 55042f010f5b6efd19d18c2a4999c8d76a38486f7698fcd81f83bf04cce2087e
  e2e_vectors.cbor.zst 7d1351ece29974300d4dd53f0b596cc28fc5e780c787084dceda42feab03d1f3
  exc_pre_lags.cbor.zst da91443de02892471851c97c72349ca9fee167edf4bb7d0238313908422fbc9a
  fe_dump.cbor.zst edd122b498bed28720f3572eeb756c99fd1954f6dc3b2b1c1d51da886aaf82a5
  gains_vectors.json 2d4c59708901368ece9ff51c275d2a8087917af3724b697e14bd4cb5a3046a9e
  gennoise_params_dump.cbor.zst 417342886ff60b3779903bccd8f9002c65bdb51ab080d10d101e5dad73d4031f
  gennoise_vectors.cbor.zst 5a98a5a220c2f86a9e9011d766a180db9a25b3d4db42c479bbc9373908defb6b
  harm_postfilter_vectors.raw.zst d98550ba94254a5293676bbebb0a20d5b9eb68337a21adc4a6830b56ce3e07fb
  hp_postfilter_vectors.raw.zst 63c9bec0a52a95714f5a4fe4188c635571504efc26df4f68f07105790cd94c7e
  inbound_capture_frames.json ce79072be859d3c1e8957e3b8682009e881303ead70c41d1833552afc1c07784
  lsf_quant_io.cbor.zst 3ea9b362afa02c56fa6e221ded955b411f71aa4656f165fca99f0d52705d7642
  lsf_seed.bin 2955655361ca4201110e74e40bec00481ac5b0c2aa636379cc08a0704965fd9e
  lsf_vectors.json 30834ff8f6880b98d6994f2f3324692af8d92f7ae4e714868802de6f74324c36
  mlow_120ms_frames.json e07db3fc73be757a84f7cffd4629e0431347fb608bd48819a3be22c4dcb89b45
  mlow_dtx_off_frames.json e42ece449cf75ab9c3285fd5b20bb6d0ef2db83008288397a70e6066355f2aff
  packed-fixtures.json a32e424d793f8b917fd32a72de0a2bc41594a22c19e42704f1687f269140dacf
  pitch_seed.bin 86f38aee8daae23cd84606c63ce000f35073be811ae300544ef718a9ced52786
  pitch_vectors.json d87b9696642e60cc00839a40ae1d83967ee6a42711d8756e973752f3b021926e
  pitchio_ground_truth.cbor.zst a041a68d3075eed63fb4cd0a7a4f0cb0a04e9ef4290e7db5ba16c634ef23153e
  pulse_vectors.cbor.zst c049acf91db2193c098c696c6ef0897fe4c916a7fd0fb6eb75981bcd4d4e03dd
  rc_vectors.cbor.zst cf756d6493c7be86dab32d94f200405f83585e9cda8b658e4e8bad44122827e3
  ref_120ms_expected.raw b675d507365286606909298b24c4aa8cbfc6e456918303caf191561130b3ff0d
  ref_dtx_off_expected.raw cdfcbea61c8af02e06bc30ab97a4b6fd62fd9aba315fb21481ac10e1e0adb974
  ref_usesmpl_expected.raw 144ca828a9106b59528fb83cc729f79f4a203a22f2d2b35e6dd93ce6b8f020cb
  sigmode_ground_truth.cbor.zst 652de3c12aa9719c9958e86a6df56e3d76fd0d4fed9a16d27df761c686e5b01e
  synth_mic.raw aec92c54ecc1e1f81dc20c5a730499af5f4efbd4ed90fea3ffab26e606f8f569
  toc_vectors.json d90b1525e5cea736b28cbf6b593ab7c9f29ded7bb752c04d34b14232a71588cb
  vad_ground_truth.json c6bd035f0775f704f1befa2a1bef213820155fc9a9df7686c96e8730d781123a
  wasm-fixtures.json 511b7f3b6ef17f4c5dd90e2a8c9970a72fbae6ea6d25fb8648fc3ed858ed1fed
  wasm_derived_120ms_frames.json 0cf159be86830546b15687e0e61a088c10f7b940fb3806a008c9a3c07cd01304
  wasm_derived_120ms_ref.raw 0bd296a4b4b12bf494c52b3733d5ede8df29ac336e01ac9eeb81385339cabdc3
  wasm_derived_frames.json c3b9c0b5140cd48401be07311ec547ec024e3e4c0841f5cdbf8178ede7d24bb3
  wasm_derived_ref.raw 91c3970882daecc54428fa1d52428a2e3fa364ced10f674af38bf1a971e2a076
  wasm_derived_vad.json f797ed038a2dd2353362facfbc778a2f41338cfea1ac8349123e2a77f3955eff
  wasm_fe.cbor.zst f38d2f1ffd7cfd5b28bc7508c38ba1b5081772cf5a72848a8146869a86f89c4e
  wasm_gennoise.cbor.zst 498c2704df5c18a8fac9ec52b1957ded45a8c86b2a2271e3eea2f526c5e1c6f9
  wasm_harm_postfilter.cbor.zst 0c0275d8f34d697393e913520e69248a0aef2f193981d6e1a5b1d66823fbb8f0
  wasm_hp_postfilter.cbor.zst 05d75526f603df3ae407ac7b9bc6c42077ca9bda382e417a72482f9e1cbcab01
  wasm_lsf_quant.cbor.zst 4a668988d4513d5c9d4f6bfe3dde2ee8d1c71712e6b24ae3697ca96e197f8087
  wasm_params.cbor.zst b35f65721608827455361b2a808e933d86e4f7aebff4f29594c6b7822347fb75
  wasm_pitch.cbor.zst d485cb83f47485bfcf90a3a92affd88bd42c5d2de322c84465e962a528ed856e
  wasm_signal_mode.cbor.zst 7d923d8ddd31a77244b125d716ecdf89d9d79d9b23b19e2d07bbe06e50ecb05f
)
list(LENGTH _mlow_files _mlow_n)
math(EXPR _mlow_last "${_mlow_n} - 1")
set(_manifest "")  # for MlowFixtures.ShaMatchesProvenance
file(MAKE_DIRECTORY ${MLOW_FIXTURE_DIR})
foreach(_i RANGE 0 ${_mlow_last} 2)
  math(EXPR _j "${_i} + 1")
  list(GET _mlow_files ${_i} _name)
  list(GET _mlow_files ${_j} _hash)
  set(_dest ${MLOW_FIXTURE_DIR}/${_name})
  if(BAILEYS_MLOW_FIXTURES_DIR)
    file(COPY_FILE ${BAILEYS_MLOW_FIXTURES_DIR}/${_name} ${_dest} ONLY_IF_DIFFERENT)
    file(SHA256 ${_dest} _got)
    if(NOT _got STREQUAL _hash)
      message(FATAL_ERROR "MLow fixture ${_name}: SHA-256 ${_got}, expected ${_hash}")
    endif()
  else()
    file(DOWNLOAD ${_mlow_base}/${_name} ${_dest} EXPECTED_HASH SHA256=${_hash} TLS_VERIFY ON)
  endif()
  string(APPEND _manifest "${_name} ${_hash}\n")
endforeach()
file(WRITE ${MLOW_FIXTURE_DIR}/SHA256SUMS "${_manifest}")
