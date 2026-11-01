# MLow seed ROMs

Copied byte for byte from whatsapp-rust `wacore/src/voip/mlow/testdata/` and
`tables.proto` @ 0d1373a8 (MIT). Zlib-compressed protobuf (`tables.proto`);
`gen_tables.cpp` expands them at build time into `tables.inc`.

```
55042f010f5b6efd19d18c2a4999c8d76a38486f7698fcd81f83bf04cce2087e  cc_seed.bin
2955655361ca4201110e74e40bec00481ac5b0c2aa636379cc08a0704965fd9e  lsf_seed.bin
86f38aee8daae23cd84606c63ce000f35073be811ae300544ef718a9ced52786  pitch_seed.bin
```

The data was extracted from the WhatsApp Web WASM build by the whatsapp-rust
authors (see their `testdata/PROVENANCE.md`); research and interoperability use.
