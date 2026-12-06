.DEFAULT_GOAL := all
#---------------------------------------------------------------------
# Makefile for KeyForge-CUDA
#---------------------------------------------------------------------

SRC = Base58.cpp IntGroup.cpp Main.cpp Bloom.cpp Random.cpp \
      Timer.cpp Int.cpp IntMod.cpp Point.cpp SECP256K1.cpp \
      KeyForge.cpp GPU/GPUGenerate.cpp hash/ripemd160.cpp \
      hash/sha256.cpp hash/sha512.cpp hash/ripemd160_sse.cpp \
      hash/sha256_sse.cpp GmpUtil.cpp CmdParse.cpp

OBJDIR = obj

ifdef gpu
OBJET = $(addprefix $(OBJDIR)/, \
        Base58.o IntGroup.o Main.o Bloom.o Random.o Timer.o Int.o \
        IntMod.o Point.o SECP256K1.o KeyForge.o GPU/GPUGenerate.o \
        hash/ripemd160.o hash/sha256.o hash/sha512.o \
        hash/ripemd160_sse.o hash/sha256_sse.o \
        GPU/GPUEngine.o GmpUtil.o CmdParse.o)
else
OBJET = $(addprefix $(OBJDIR)/, \
        Base58.o IntGroup.o Main.o Bloom.o Random.o Timer.o Int.o \
        IntMod.o Point.o SECP256K1.o KeyForge.o GPU/GPUGenerate.o \
        hash/ripemd160.o hash/sha256.o hash/sha512.o \
        hash/ripemd160_sse.o hash/sha256_sse.o \
        GmpUtil.o CmdParse.o)
endif

CXX        = g++
CUDA       = /usr
NVCC       = /usr/bin/nvcc
ccap       = $(shell echo $(CCAP) | tr -d '.')
MAXREG    ?= 128
GRPSIZE   ?= 2048

ifdef CCAP
GENCODE    = -gencode=arch=compute_$(ccap),code=sm_$(ccap)
else
GENCODE    = -gencode=arch=compute_75,code=sm_75 -gencode=arch=compute_86,code=sm_86
endif

WARNFLAGS  = -Wall -Wextra -Wno-unused-parameter -Wno-write-strings

ifdef gpu
ifdef debug
CXXFLAGS   = -std=c++17 -DGRP_SIZE=$(GRPSIZE) -DWITHGPU -m64 -mssse3 $(WARNFLAGS) -g -I. -I$(CUDA)/include
else
CXXFLAGS   = -std=c++17 -DGRP_SIZE=$(GRPSIZE) -DWITHGPU -m64 -mssse3 $(WARNFLAGS) -O2 -fno-strict-aliasing -I. -I$(CUDA)/include
endif
LFLAGS     = -lgmp -lpthread -L$(CUDA)/lib64 -L/usr/lib/x86_64-linux-gnu -lcudart
else
ifdef debug
CXXFLAGS   = -std=c++17 -DGRP_SIZE=$(GRPSIZE) -m64 -mssse3 $(WARNFLAGS) -g -I. -I$(CUDA)/include
else
CXXFLAGS   = -std=c++17 -DGRP_SIZE=$(GRPSIZE) -m64 -mssse3 $(WARNFLAGS) -O2 -fno-strict-aliasing -I. -I$(CUDA)/include
endif
LFLAGS     = -lgmp -lpthread
endif

ifdef gpu
ifdef debug
$(OBJDIR)/GPU/GPUEngine.o: GPU/GPUEngine.cu
	$(NVCC) -G -maxrregcount=0 -DGRP_SIZE=$(GRPSIZE) --ptxas-options=-v --compile -allow-unsupported-compiler --compiler-options -fPIC -m64 -g -I$(CUDA)/include $(GENCODE) -o $(OBJDIR)/GPU/GPUEngine.o -c GPU/GPUEngine.cu
else
$(OBJDIR)/GPU/GPUEngine.o: GPU/GPUEngine.cu
	$(NVCC) -maxrregcount=$(MAXREG) -DGRP_SIZE=$(GRPSIZE) --ptxas-options=-v --compile -allow-unsupported-compiler --compiler-options -fPIC -m64 -O3 -I$(CUDA)/include $(GENCODE) -o $(OBJDIR)/GPU/GPUEngine.o -c GPU/GPUEngine.cu
endif
endif

$(OBJDIR)/%.o : %.cpp
	$(CXX) $(CXXFLAGS) -o $@ -c $<

all: KeyForge

KeyForge: $(OBJET)
	@echo Making KeyForge...
	$(CXX) $(OBJET) $(LFLAGS) -o KeyForge

$(OBJET): | $(OBJDIR) $(OBJDIR)/GPU $(OBJDIR)/hash

$(OBJDIR):
	mkdir -p $(OBJDIR)

$(OBJDIR)/GPU: $(OBJDIR)
	mkdir -p $(OBJDIR)/GPU

$(OBJDIR)/hash: $(OBJDIR)
	mkdir -p $(OBJDIR)/hash

clean:
	@echo Cleaning...
	@rm -rf $(OBJDIR) KeyForge
