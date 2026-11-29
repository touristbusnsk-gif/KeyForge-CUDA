#include <cstdint>
#include <csignal>
#include <fstream>
#include <iostream>
#include <string>
#include <cstring>
#include <stdexcept>
#include <cassert>
#include <algorithm>
#include <cctype>
#ifndef WIN64
#include <unistd.h>
#endif

#include "Timer.h"
#include "KeyForge.h"
#include "Base58.h"
#include "CmdParse.h"
#include "Random.h"

#define RELEASE "1.0.0"

using namespace std;

volatile sig_atomic_t should_exit = 0;

void usage()
{
	printf("KeyForge-CUDA v" RELEASE " - High-Performance Bitcoin GPU Key Scanner\n");
	printf("Usage: KeyForge [OPTIONS...] [TARGET]\n");
	printf("Where TARGET is a single Bitcoin P2PKH address or xpoint, or -i FILE for multiple targets\n\n");
	printf("-h, --help                               : Display this message\n");
	printf("-c, --check                              : Run internal math self-check\n");
	printf("-u, --uncomp                             : Search uncompressed keys\n");
	printf("-b, --both                               : Search both compressed and uncompressed keys\n");
	printf("-g, --gpu                                : Enable GPU calculation\n");
	printf("--gpui GPU ids: 0,1,...                  : List of GPU(s) to use, default is 0\n");
	printf("--gpux GPU gridsize: g0x,g0y,g1x,g1y,... : Specify GPU(s) kernel gridsize\n");
	printf("-t, --thread N                           : Specify number of CPU threads\n");
	printf("-i, --in FILE                            : Read sorted binary hash160 or xpoint file\n");
	printf("-o, --out FILE                           : Write found keys to FILE (default: Found.txt)\n");
	printf("-m, --mode MODE                          : Search mode:\n");
	printf("                                               ADDRESS  : single BTC address\n");
	printf("                                               ADDRESSES: multiple BTC hash160s\n");
	printf("                                               XPOINT   : single BTC pubkey X-coordinate\n");
	printf("                                               XPOINTS  : multiple BTC pubkey X-coordinates\n");
	printf("-l, --list                               : List CUDA-enabled devices\n");
	printf("--range KEYSPACE                         : Specify hex range:\n");
	printf("                                               START:END\n");
	printf("                                               START:+COUNT\n");
	printf("                                               START\n");
	printf("                                               :END\n");
	printf("                                               :+COUNT\n");
	printf("-r, --rkey MKEYS                         : Random jump interval in MegaKeys (0 = sequential)\n");
	printf("-v, --version                            : Show version\n");
}

static bool isValidHex(const std::string& h)
{
	if (h.empty())
		return false;
	for (unsigned char c : h) {
		if (!std::isxdigit(c))
			return false;
	}
	return true;
}

void getInts(const string& name, vector<int>& tokens, const string& text, char sep)
{
	size_t start = 0, end = 0;
	tokens.clear();
	try {
		while ((end = text.find(sep, start)) != string::npos) {
			tokens.push_back(std::stoi(text.substr(start, end - start)));
			start = end + 1;
		}
		tokens.push_back(std::stoi(text.substr(start)));
	}
	catch (const std::exception&) {
		printf("Invalid %s argument, number expected\n", name.c_str());
		usage();
		exit(-1);
	}
}

int parseSearchMode(const std::string& s)
{
	std::string stype = s;
	std::transform(stype.begin(), stype.end(), stype.begin(),
		[](unsigned char c) { return (char)std::tolower(c); });

	if (stype == "address")   return SEARCH_MODE_SA;
	if (stype == "xpoint")    return SEARCH_MODE_SX;
	if (stype == "addresses") return SEARCH_MODE_MA;
	if (stype == "xpoints")   return SEARCH_MODE_MX;

	printf("Invalid search mode format: %s\n", stype.c_str());
	usage();
	exit(-1);
}

bool parseRange(const std::string& s, Int& start, Int& end)
{
	size_t pos = s.find(':');
	if (pos == std::string::npos) {
		if (!isValidHex(s)) return false;
		start.SetBase16(s.c_str());
		end.Set(&start);
		end.Add(0xFFFFFFFFFFFFULL);
		return true;
	}

	std::string left = s.substr(0, pos);
	std::string right = s.substr(pos + 1);
	if (right.empty()) return false;

	if (left.empty()) {
		start.SetInt32(1);
	}
	else {
		if (!isValidHex(left)) return false;
		start.SetBase16(left.c_str());
	}

	if (right[0] == '+') {
		std::string cnt = right.substr(1);
		if (!isValidHex(cnt)) return false;
		Int t;
		t.SetBase16(cnt.c_str());
		end.Set(&start);
		end.Add(&t);
	}
	else {
		if (!isValidHex(right)) return false;
		end.SetBase16(right.c_str());
	}
	return true;
}

#ifdef WIN64
BOOL WINAPI CtrlHandler(DWORD fdwCtrlType)
{
	if (fdwCtrlType == CTRL_C_EVENT) {
		should_exit = 1;
	}
	return TRUE;
}
#else
void CtrlHandler(int)
{
	should_exit = 1;
}
#endif

int main(int argc, char** argv)
{
	Timer::Init();
	rseed(Timer::getSeed32());

	bool gpuEnable = false;
	int compMode = SEARCH_COMPRESSED;
	vector<int> gpuId = { 0 };
	vector<int> gridSize;

	string outputFile = "Found.txt";
	string inputFile = "";
	string address = "";
	string xpoint = "";

	std::vector<unsigned char> hashORxpoint;
	int nbCPUThread = Timer::getCoreNumber();

	bool tSpecified = false;
	bool useSSE = true;
	uint32_t maxFound = 1024 * 64;
	uint64_t rKey = 0;

	Int rangeStart;
	Int rangeEnd;
	rangeStart.SetInt32(0);
	rangeEnd.SetInt32(0);

	int searchMode = 0;

	CmdParse parser;
	parser.add("-h", "--help", false);
	parser.add("-c", "--check", false);
	parser.add("-l", "--list", false);
	parser.add("-u", "--uncomp", false);
	parser.add("-b", "--both", false);
	parser.add("-g", "--gpu", false);
	parser.add("", "--gpui", true);
	parser.add("", "--gpux", true);
	parser.add("-t", "--thread", true);
	parser.add("-i", "--in", true);
	parser.add("-o", "--out", true);
	parser.add("-m", "--mode", true);
	parser.add("", "--range", true);
	parser.add("-r", "--rkey", true);
	parser.add("-v", "--version", false);

	if (argc == 1) {
		usage();
		return 0;
	}
	try {
		parser.parse(argc, argv);
	}
	catch (std::string err) {
		printf("Error: %s\n", err.c_str());
		usage();
		return -1;
	}

	std::vector<OptArg> args = parser.getArgs();
	for (unsigned int i = 0; i < args.size(); i++) {
		OptArg optArg = args[i];
		try {
			if (optArg.equals("-h", "--help")) {
				usage();
				return 0;
			}
			else if (optArg.equals("-c", "--check")) {
				printf("KeyForge-CUDA v" RELEASE "\n\nChecking... Secp256K1\n\n");
				Secp256K1* secp = new Secp256K1();
				secp->Init();
				secp->Check();
				printf("\n\nChecking... Int\n\n");
				Int* K = new Int();
				K->SetBase16("3EF7CEF65557B61DC4FF2313D0049C584017659A32B002C105D04A19DA52CB47");
				K->Check();
				delete secp;
				delete K;
				printf("\n\nChecked successfully\n\n");
				return 0;
			}
			else if (optArg.equals("-l", "--list")) {
#ifdef WITHGPU
				GPUEngine::PrintCudaInfo();
#else
				printf("GPU code not compiled, use -DWITHGPU when compiling.\n");
#endif
				return 0;
			}
			else if (optArg.equals("-u", "--uncomp")) {
				compMode = SEARCH_UNCOMPRESSED;
			}
			else if (optArg.equals("-b", "--both")) {
				compMode = SEARCH_BOTH;
			}
			else if (optArg.equals("-g", "--gpu")) {
				gpuEnable = true;
				if (!tSpecified) nbCPUThread = 0;
			}
			else if (optArg.equals("", "--gpui")) {
				getInts("--gpui", gpuId, optArg.arg, ',');
			}
			else if (optArg.equals("", "--gpux")) {
				getInts("--gpux", gridSize, optArg.arg, ',');
			}
			else if (optArg.equals("-t", "--thread")) {
				nbCPUThread = std::stoi(optArg.arg);
				tSpecified = true;
			}
			else if (optArg.equals("-i", "--in")) {
				inputFile = optArg.arg;
			}
			else if (optArg.equals("-o", "--out")) {
				outputFile = optArg.arg;
			}
			else if (optArg.equals("-m", "--mode")) {
				searchMode = parseSearchMode(optArg.arg);
			}
			else if (optArg.equals("", "--range")) {
				if (!parseRange(optArg.arg, rangeStart, rangeEnd)) {
					printf("Error: invalid hex range '%s'\n", optArg.arg.c_str());
					usage();
					return -1;
				}
			}
			else if (optArg.equals("-r", "--rkey")) {
				rKey = std::stoull(optArg.arg);
			}
			else if (optArg.equals("-v", "--version")) {
				printf("KeyForge-CUDA v" RELEASE "\n");
				return 0;
			}
		}
		catch (const std::exception& e) {
			printf("Error: %s\n", e.what());
			usage();
			return -1;
		}
		catch (std::string err) {
			printf("Error: %s\n", err.c_str());
			usage();
			return -1;
		}
	}

	if (searchMode == (int)SEARCH_MODE_MX || searchMode == (int)SEARCH_MODE_SX)
		useSSE = false;

	std::vector<std::string> ops = parser.getOperands();
	if (ops.empty()) {
		if (inputFile.empty()) {
			printf("Error: missing target address/xpoint or -i input file\n");
			usage();
			return -1;
		}
		if (searchMode != SEARCH_MODE_MA && searchMode != SEARCH_MODE_MX) {
			printf("Error: use -m ADDRESSES or -m XPOINTS with -i input file\n");
			usage();
			return -1;
		}
	}
	else {
		if (ops.size() != 1) {
			printf("Error: expected a single target operand (use -i FILE for multiple)\n");
			usage();
			return -1;
		}
		if (searchMode != SEARCH_MODE_SA && searchMode != SEARCH_MODE_SX) {
			printf("Error: use -m ADDRESS or -m XPOINT for a single target\n");
			usage();
			return -1;
		}

		if (searchMode == (int)SEARCH_MODE_SA) {
			address = ops[0];
			if (address.length() < 26 || address.length() > 35 || address[0] != '1') {
				printf("Error: invalid Bitcoin P2PKH address '%s'\n", address.c_str());
				return -1;
			}
			if (!DecodeBase58(address, hashORxpoint) || hashORxpoint.size() != 25) {
				printf("Error: failed to decode Base58Check address '%s'\n", address.c_str());
				return -1;
			}
			hashORxpoint.erase(hashORxpoint.begin());
			hashORxpoint.erase(hashORxpoint.begin() + 20, hashORxpoint.end());
			assert(hashORxpoint.size() == 20);
		}
		else if (searchMode == (int)SEARCH_MODE_SX) {
			xpoint = ops[0];
			if (!isValidHex(xpoint) || xpoint.length() > 64) {
				printf("Error: invalid hex xpoint '%s'\n", xpoint.c_str());
				return -1;
			}
			unsigned char xpbytes[32];
			Int xp;
			xp.SetBase16(xpoint.c_str());
			xp.Get32Bytes(xpbytes);
			hashORxpoint.assign(xpbytes, xpbytes + 32);
		}
	}

	if (gridSize.empty()) {
		for (size_t i = 0; i < gpuId.size(); i++) {
			gridSize.push_back(-1);
			gridSize.push_back(128);
		}
	}
	if (gridSize.size() != gpuId.size() * 2) {
		printf("Error: invalid --gpux / --gpui argument count\n");
		return -1;
	}

	if (rangeStart.GetBitLength() <= 0 || rangeStart.IsGreater(&rangeEnd)) {
		printf("Error: invalid range (start must be >= 1 and start <= end)\n");
		return -1;
	}
	if (nbCPUThread > 0 && gpuEnable) {
		printf("Error: CPU and GPU modes cannot be combined (use -t 0 with -g)\n");
		return -1;
	}

	printf("\nKeyForge-CUDA v" RELEASE "\n\n");
	printf("COMP MODE    : %s\n",
		compMode == SEARCH_COMPRESSED ? "COMPRESSED" :
		(compMode == SEARCH_UNCOMPRESSED ? "UNCOMPRESSED" : "COMPRESSED & UNCOMPRESSED"));
	printf("SEARCH MODE  : %s\n",
		searchMode == (int)SEARCH_MODE_MA ? "Multi Address" :
		(searchMode == (int)SEARCH_MODE_SA ? "Single Address" :
		(searchMode == (int)SEARCH_MODE_MX ? "Multi X Points" : "Single X Point")));
	printf("DEVICE       : %s\n", gpuEnable ? "GPU" : "CPU");
	printf("CPU THREAD   : %d\n", nbCPUThread);
	if (gpuEnable) {
		printf("GPU IDS      : ");
		for (size_t i = 0; i < gpuId.size(); i++) {
			printf("%d%s", gpuId[i], (i + 1 < gpuId.size()) ? ", " : "\n");
		}
		printf("GPU GRIDSIZE : ");
		for (size_t i = 0; i < gridSize.size(); i++) {
			printf("%d%s", gridSize[i],
				(i + 1 < gridSize.size()) ? (((i + 1) % 2 != 0) ? "x" : ", ") : "\n");
		}
	}
	printf("SSE          : %s\n", useSSE ? "YES" : "NO");
	printf("RKEY         : %llu Mkeys\n", (unsigned long long)rKey);
	printf("MAX FOUND    : %u\n", maxFound);
	switch (searchMode) {
	case (int)SEARCH_MODE_MA: printf("BTC HASH160s : %s\n", inputFile.c_str()); break;
	case (int)SEARCH_MODE_SA: printf("BTC ADDRESS  : %s\n", address.c_str()); break;
	case (int)SEARCH_MODE_MX: printf("BTC XPOINTS  : %s\n", inputFile.c_str()); break;
	case (int)SEARCH_MODE_SX: printf("BTC XPOINT   : %s\n", xpoint.c_str()); break;
	default: break;
	}
	printf("OUTPUT FILE  : %s\n", outputFile.c_str());

#ifdef WIN64
	if (!SetConsoleCtrlHandler(CtrlHandler, TRUE)) {
		printf("Error: could not set Ctrl-C handler\n");
		return -1;
	}
#else
	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = CtrlHandler;
	sigaction(SIGINT, &sa, nullptr);
	sigaction(SIGTERM, &sa, nullptr);
#endif

	KeyForge* engine = nullptr;
	if (searchMode == (int)SEARCH_MODE_MA || searchMode == (int)SEARCH_MODE_MX) {
		engine = new KeyForge(inputFile, compMode, searchMode, gpuEnable, outputFile, useSSE,
			maxFound, rKey, rangeStart.GetBase16(), rangeEnd.GetBase16(), should_exit);
	}
	else {
		engine = new KeyForge(hashORxpoint, compMode, searchMode, gpuEnable, outputFile, useSSE,
			maxFound, rKey, rangeStart.GetBase16(), rangeEnd.GetBase16(), should_exit);
	}

	engine->Search(nbCPUThread, gpuId, gridSize, should_exit);
	delete engine;
	printf("\n\nBYE\n");
	return 0;
}
