#ifndef KEYFORGEH
#define KEYFORGEH

#include <atomic>
#include <csignal>
#include <mutex>
#include <string>
#include <vector>
#include "SECP256k1.h"
#include "Bloom.h"
#include "GPU/GPUEngine.h"
#ifdef WIN64
#include <Windows.h>
#endif

#define CPU_GRP_SIZE (1024*2)

class KeyForge;

struct TH_PARAM {
	KeyForge* obj = nullptr;
	int threadId = 0;
	std::atomic<bool> isRunning{false};
	std::atomic<bool> hasStarted{false};

	int gridSizeX = 0;
	int gridSizeY = 0;
	int gpuId = 0;

	Int rangeStart;
	Int rangeEnd;
	std::atomic<bool> rKeyRequest{false};
};

class KeyForge
{
public:
	KeyForge(const std::string& inputFile, int compMode, int searchMode, bool useGpu,
		const std::string& outputFile, bool useSSE, uint32_t maxFound, uint64_t rKey,
		const std::string& rangeStart, const std::string& rangeEnd, volatile sig_atomic_t& should_exit);

	KeyForge(const std::vector<unsigned char>& hashORxpoint, int compMode, int searchMode,
		bool useGpu, const std::string& outputFile, bool useSSE, uint32_t maxFound, uint64_t rKey,
		const std::string& rangeStart, const std::string& rangeEnd, volatile sig_atomic_t& should_exit);

	~KeyForge();

	void Search(int nbThread, std::vector<int> gpuId, std::vector<int> gridSize, volatile sig_atomic_t& should_exit);
	void FindKeyCPU(TH_PARAM* p);
	void FindKeyGPU(TH_PARAM* p);

private:
	void InitGenratorTable();

	std::string GetHex(std::vector<unsigned char>& buffer);
	bool checkPrivKey(std::string addr, Int& key, int32_t incr, bool mode);
	bool checkPrivKeyX(Int& key, int32_t incr, bool mode);

	void checkMultiAddresses(bool compressed, Int key, int i, Point p1);
	void checkSingleAddress(bool compressed, Int key, int i, Point p1);
	void checkMultiXPoints(bool compressed, Int key, int i, Point p1);
	void checkSingleXPoint(bool compressed, Int key, int i, Point p1);

	void checkMultiAddressesSSE(bool compressed, Int key, int i, Point p1, Point p2, Point p3, Point p4);
	void checkSingleAddressesSSE(bool compressed, Int key, int i, Point p1, Point p2, Point p3, Point p4);

	void output(std::string addr, std::string pAddr, std::string pAddrHex, std::string pubKey);
	bool isAlive(TH_PARAM* p);
	bool hasStarted(TH_PARAM* p);
	uint64_t getGPUCount();
	uint64_t getCPUCount();
	void rKeyRequest(TH_PARAM* p);
	void SetupRanges(uint32_t totalThreads);

	void getCPUStartingKey(Int& tRangeStart, Int& tRangeEnd, Int& key, Point& startP);
	void getGPUStartingKeys(Int& tRangeStart, Int& tRangeEnd, int groupSize, int nbThread, Int* keys, Point* p);

	int CheckBloomBinary(const uint8_t* _xx, uint32_t K_LENGTH);
	bool MatchHash(uint32_t* _h);
	bool MatchXPoint(uint32_t* _h);
	std::string formatThousands(uint64_t x);
	char* toTimeStr(int sec, char* timeStr);

	Secp256K1* secp = nullptr;
	Bloom* bloom = nullptr;

	std::atomic<uint64_t> counters[256];
	double startTime = 0.0;

	int compMode = SEARCH_COMPRESSED;
	int searchMode = 0;

	bool useGpu = false;
	std::atomic<bool> endOfSearch{false};
	int nbCPUThread = 0;
	int nbGPUThread = 0;
	std::atomic<uint64_t> nbFoundKey{0};
	uint64_t targetCounter = 0;

	std::string outputFile;
	std::string inputFile;
	uint32_t hash160[5] = {0};
	uint32_t xpoint[8] = {0};
	bool useSSE = true;

	Int rangeStart;
	Int rangeEnd;
	Int rangeDiff;
	Int rangeDiff2;

	uint32_t maxFound = 0;
	uint64_t rKey = 0;
	uint64_t lastrKey = 0;

	uint8_t* DATA = nullptr;
	uint64_t TOTAL_COUNT = 0;
	uint64_t BLOOM_N = 0;

	std::mutex outputMutex;
};

#endif // KEYFORGEH
