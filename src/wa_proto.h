#pragma once
// WAProto.pb.h for every file in the library and its users: include this, not
// the generated header.
//
// WAProto has enum values named DELETE, ERROR and WIN32, which Windows
// headers (DELETE, ERROR) and MinGW compilers (WIN32) define as macros.
// protobuf 21.12's port_def.inc saves and undefines that kind of macro only
// under _MSC_VER, so on MinGW a file that sees <windows.h> first - anything
// using sockets, or IXWebSocket in the tests - fails to compile. The macros
// are set aside around the generated header and restored after it.
#pragma push_macro("DELETE")
#pragma push_macro("ERROR")
#pragma push_macro("WIN32")
#undef DELETE
#undef ERROR
#undef WIN32
#include "WAProto.pb.h"
#pragma pop_macro("WIN32")
#pragma pop_macro("ERROR")
#pragma pop_macro("DELETE")
