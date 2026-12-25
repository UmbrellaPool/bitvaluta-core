// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <primitives/block.h>

#include <crypto/scrypt.h>
#include <crypto/verthash.h>
#include <hash.h>
#include <streams.h>
#include <tinyformat.h>
#include <arith_uint256.h>

#define BEGIN(a) ((char*)&(a))
#define END(a) ((char*)&((&(a))[1]))

int WITNESS_SCALE_FACTOR = WITNESS_SCALE_FACTOR_PART;

uint256 CBlockHeader::GetHash() const
{
    return (HashWriter{} << *this).GetHash();
}

int CBlockHeader::GetAlgo() const
{
    switch (nVersion & BLOCK_VERSION_ALGO)
    {
        case BLOCK_VERSION_SCRYPT:
            return ALGO_SCRYPT;
        case BLOCK_VERSION_SHA256D:
            return ALGO_SHA256D;
        case BLOCK_VERSION_GHOSTRIDER:
            return ALGO_GHOSTRIDER;
        case BLOCK_VERSION_VERTHASH:
            return ALGO_VERTHASH;
    }
    return ALGO_UNKNOWN;
}

uint256 CBlockHeader::GetPoWAlgoHash(const Consensus::Params& params) const
{
    switch (GetAlgo())
    {
        case ALGO_SHA256D:
            return GetHash();
        case ALGO_SCRYPT:
        {
            DataStream ss{};
            ss << *this;
            uint256 thash;
            scrypt_1024_1_1_256(reinterpret_cast<const char*>(ss.data()), reinterpret_cast<char*>(thash.data()));
            return thash;
        }
        case ALGO_GHOSTRIDER:
        {
            return HashGR(BEGIN(nVersion), END(nNonce), hashPrevBlock);
        }
        case ALGO_VERTHASH:
        {
            DataStream ss{};
            ss << *this;
            uint256 thash;
            Verthash::Hash(reinterpret_cast<const char*>(ss.data()), reinterpret_cast<char*>(thash.data()));
            return thash;
        }
        case ALGO_UNKNOWN:
            return ArithToUint256(~arith_uint256(0));
    }
    assert(false);
    return GetHash();
}

std::string CBlock::ToString() const
{
    std::stringstream s;
    s << strprintf("CBlock(hash=%s, ver=0x%08x, pow_algo=%d, hashPrevBlock=%s, hashMerkleRoot=%s, hashWitnessMerkleRoot=%s, nTime=%u, nBits=%08x, nNonce=%u, vtx=%u)\n",
        GetHash().ToString(),
        nVersion,
        GetAlgo(),
        hashPrevBlock.ToString(),
        hashMerkleRoot.ToString(),
        hashWitnessMerkleRoot.ToString(),
        nTime, nBits, nNonce,
        vtx.size());
    for (const auto& tx : vtx) {
        s << "  " << tx->ToString() << "\n";
    }
    return s.str();
}

std::string GetAlgoName(int Algo)
{
    switch (Algo)
    {
        case ALGO_SHA256D:
            return std::string("sha256d");
        case ALGO_SCRYPT:
            return std::string("scrypt");
        case ALGO_GHOSTRIDER:
            return std::string("ghostrider");
        case ALGO_VERTHASH:
            return std::string("verthash");
    }
    return std::string("unknown");
}

int GetAlgoByName(std::string strAlgo, int fallback)
{
    transform(strAlgo.begin(),strAlgo.end(),strAlgo.begin(),::tolower);
    if (strAlgo == "sha" || strAlgo == "sha256" || strAlgo == "sha256d")
        return ALGO_SHA256D;
    else if (strAlgo == "scrypt")
        return ALGO_SCRYPT;
    else if (strAlgo == "ghostrider" || strAlgo == "ghost" || strAlgo == "gr")
        return ALGO_GHOSTRIDER;
    else if (strAlgo == "verthash" || strAlgo == "vert")
        return ALGO_VERTHASH;
    else
        return fallback;
}
