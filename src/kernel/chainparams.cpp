// Copyright (c) 2010 Satoshi Nakamoto
// Copyright (c) 2009-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <kernel/chainparams.h>

#include <chainparamsseeds.h>
#include <consensus/amount.h>
#include <consensus/merkle.h>
#include <consensus/params.h>
#include <key/keyutil.h>
#include <kernel/messagestartchars.h>
#include <logging.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/strencodings.h>

#include <algorithm>
#include <cassert>
#include <cstdint>
#include <cstring>
#include <type_traits>

int64_t CChainParams::GetCoinYearReward(int64_t nTime) const
{
    static const int64_t nSecondsInYear = 365 * 24 * 60 * 60;

    if (GetChainType() != ChainType::REGTEST) {
        if (nTime >= consensus.inflation_adjust_time) {
            int64_t nPeriodsSinceHF3 = (nTime - consensus.inflation_adjust_time) / nSecondsInYear;
            if (nPeriodsSinceHF3 >= 0 && nPeriodsSinceHF3 < 6) {
                return (7 - nPeriodsSinceHF3) * (CENT / 2);
            }
            return 1 * CENT;
        }
        if (nTime >= consensus.exploit_fix_2_time) {
            int64_t nPeriodsSinceHF2 = (nTime - consensus.exploit_fix_2_time) / (nSecondsInYear * 2);
            if (nPeriodsSinceHF2 >= 0 && nPeriodsSinceHF2 < 2) {
                return (8 - nPeriodsSinceHF2) * CENT;
            }
            return 6 * CENT;
        }

        int64_t nYearsSinceGenesis = (nTime - genesis.nTime) / nSecondsInYear;
        if (nYearsSinceGenesis >= 0 && nYearsSinceGenesis < 3) {
            return (5 - nYearsSinceGenesis) * CENT;
        }
    }
    return nCoinYearReward;
}

bool CChainParams::IsBech32Prefix(const std::vector<unsigned char> &vchPrefixIn) const
{
    for (auto &hrp : bech32Prefixes)  {
        if (vchPrefixIn == hrp) {
            return true;
        }
    }
    return false;
}

bool CChainParams::IsBech32Prefix(const std::vector<unsigned char> &vchPrefixIn, CChainParams::Base58Type &rtype) const
{
    for (size_t k = 0; k < MAX_BASE58_TYPES; ++k) {
        auto &hrp = bech32Prefixes[k];
        if (vchPrefixIn == hrp) {
            rtype = static_cast<CChainParams::Base58Type>(k);
            return true;
        }
    }
    return false;
}

bool CChainParams::IsBech32Prefix(const char *ps, size_t slen, CChainParams::Base58Type &rtype) const
{
    for (size_t k = 0; k < MAX_BASE58_TYPES; ++k) {
        const auto &hrp = bech32Prefixes[k];
        size_t hrplen = hrp.size();
        if (hrplen > 0 &&
            slen > hrplen &&
            strncmp(ps, (const char*)&hrp[0], hrplen) == 0) {
            rtype = static_cast<CChainParams::Base58Type>(k);
            return true;
        }
    }
    return false;
}

static CBlock CreateGenesisBlock(const char* pszTimestamp, const CScript& genesisOutputScript, uint32_t nTime, uint32_t nNonce, uint32_t nBits, int32_t nVersion, const CAmount& genesisReward)
{
    CMutableTransaction txNew;
    txNew.version = 1;
    txNew.vin.resize(1);
    txNew.vout.resize(1);
    txNew.vin[0].scriptSig = CScript() << 486604799 << CScriptNum(4) << std::vector<unsigned char>((const unsigned char*)pszTimestamp, (const unsigned char*)pszTimestamp + strlen(pszTimestamp));
    txNew.vout[0].nValue = genesisReward;
    txNew.vout[0].scriptPubKey = genesisOutputScript;

    CBlock genesis;
    genesis.nTime    = nTime;
    genesis.nBits    = nBits;
    genesis.nNonce   = nNonce;
    genesis.nVersion = nVersion;
    genesis.vtx.push_back(MakeTransactionRef(std::move(txNew)));
    genesis.hashPrevBlock.SetNull();
    genesis.hashMerkleRoot = BlockMerkleRoot(genesis);
    return genesis;
}

static CBlock CreateGenesisBlock(uint32_t nTime, uint32_t nNonce, uint32_t nBits, int32_t nVersion, const CAmount& genesisReward)
{
    const char* pszTimestamp = "The Times 03/Jan/2009 Chancellor on brink of second bailout for banks";
    const CScript genesisOutputScript = CScript() << ParseHex("04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f") << OP_CHECKSIG;
    return CreateGenesisBlock(pszTimestamp, genesisOutputScript, nTime, nNonce, nBits, nVersion, genesisReward);
}

/**
 * Main network on which people trade goods and services.
 */
class CMainParams : public CChainParams {
public:
    CMainParams() {
        m_chain_type = ChainType::MAIN;
        consensus.signet_blocks = false;
        consensus.signet_challenge.clear();
        consensus.nSubsidyHalvingInterval = 210000;
        consensus.BIP34Height = 0;
        consensus.BIP65Height = 0;
        consensus.BIP66Height = 0;
        consensus.CSVHeight = 1;
        consensus.SegwitHeight = 0;
        consensus.MinBIP9WarningHeight = 0;

        consensus.OpIsCoinstakeTime = 0;
        consensus.fAllowOpIsCoinstakeWithP2PKH = true;
        consensus.nPaidSmsgTime = 0;
        consensus.smsg_fee_time = 0;
        consensus.bulletproof_time = 0;
        consensus.rct_time = 0;
        consensus.smsg_difficulty_time = 0;
        consensus.exploit_fix_1_time = 0;
        consensus.exploit_fix_2_time = 0;
        consensus.exploit_fix_2_height = 0;
        consensus.clamp_tx_version_time = 0;
        consensus.exploit_fix_3_time = 0;
        consensus.m_taproot_time = 0;
        consensus.inflation_adjust_time = 0;

        consensus.m_frozen_anon_index = 0;
        consensus.m_frozen_blinded_height = 0;

        consensus.smsg_fee_period = 5040;
        consensus.smsg_fee_funding_tx_per_k = 200000;
        consensus.smsg_fee_msg_per_day_per_k = 50000;
        consensus.smsg_fee_max_delta_percent = 43;
        consensus.smsg_min_difficulty = 0x1effffff;
        consensus.smsg_difficulty_max_delta = 0xffff;

        // Proof of work parameters - PoW/PoS Hybrid from block 1
        consensus.powLimit = uint256S("00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        consensus.nPowTargetTimespan = 14 * 24 * 60 * 60; // two weeks
        consensus.nPowTargetSpacing = 10 * 60;
        consensus.fPowAllowMinDifficultyBlocks = false;
        consensus.fPowNoRetargeting = false;
        consensus.nRuleChangeActivationThreshold = 1815; // 90% of 2016
        consensus.nMinerConfirmationWindow = 2016;

        // DigiByte MultiShield multi-algo parameters
        consensus.initialTarget[ALGO_SHA256D] = uint256S("00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        consensus.initialTarget[ALGO_SCRYPT] = uint256S("00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        consensus.initialTarget[ALGO_GHOSTRIDER] = uint256S("00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        consensus.initialTarget[ALGO_VERTHASH] = uint256S("00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        consensus.fEasyPow = false;

        consensus.nTargetTimespan = 14 * 24 * 60 * 60;
        consensus.nTargetSpacing = 10 * 60;
        consensus.nInterval = consensus.nPowTargetTimespan / consensus.nPowTargetSpacing;
        consensus.nDiffChangeTarget = 0;
        consensus.nTargetTimespanRe = 14 * 24 * 60 * 60;
        consensus.nTargetSpacingRe = 10 * 60;
        consensus.nIntervalRe = consensus.nTargetTimespanRe / consensus.nTargetSpacingRe;
        consensus.patchBlockRewardDuration = 0;
        consensus.patchBlockRewardDuration2 = 0;

        consensus.nAveragingInterval = 10;
        consensus.multiAlgoTargetSpacing = 60;
        consensus.multiAlgoTargetSpacingV4 = 60;
        consensus.nAveragingTargetTimespan = consensus.nAveragingInterval * consensus.multiAlgoTargetSpacing;
        consensus.nAveragingTargetTimespanV4 = consensus.nAveragingInterval * consensus.multiAlgoTargetSpacingV4;

        consensus.nMaxAdjustDown = 50;
        consensus.nMaxAdjustUp = 100;
        consensus.nMaxAdjustDown = 50;
        consensus.nMaxAdjustUp = 100;
        consensus.nMaxAdjustDownV4 = 50;
        consensus.nMaxAdjustUpV4 = 100;

        consensus.nMinActualTimespan = consensus.nAveragingTargetTimespan * (100 - consensus.nMaxAdjustUp) / 100;
        consensus.nMaxActualTimespan = consensus.nAveragingTargetTimespan * (100 + consensus.nMaxAdjustDown) / 100;
        consensus.nMinActualTimespanV3 = consensus.nAveragingTargetTimespan * (100 - consensus.nMaxAdjustUp) / 100;
        consensus.nMaxActualTimespanV3 = consensus.nAveragingTargetTimespan * (100 + consensus.nMaxAdjustDown) / 100;
        consensus.nMinActualTimespanV4 = consensus.nAveragingTargetTimespanV4 * (100 - consensus.nMaxAdjustUpV4) / 100;
        consensus.nMaxActualTimespanV4 = consensus.nAveragingTargetTimespanV4 * (100 + consensus.nMaxAdjustDownV4) / 100;

        consensus.nLocalTargetAdjustment = 6;
        consensus.nLocalDifficultyAdjustment = 6;

        consensus.multiAlgoDiffChangeTarget = 0;
        consensus.alwaysUpdateDiffChangeTarget = 100;
        consensus.workComputationChangeTarget = 2000;
        consensus.algoSwapChangeTarget = 0;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].min_activation_height = 0;

        // Deployment of Taproot (BIPs 340-342)
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].bit = 2;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nStartTime = Consensus::BIP9Deployment::ALWAYS_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].min_activation_height = 0;

        consensus.nMinimumChainWork = uint256{};
        consensus.defaultAssumeValid = uint256{};

        consensus.nMinRCTOutputDepth = 12;

        // Message start characters
        pchMessageStart[0] = 0xfb;
        pchMessageStart[1] = 0xf2;
        pchMessageStart[2] = 0xef;
        pchMessageStart[3] = 0xb4;
        nDefaultPort = 37000;
        nPruneAfterHeight = 100000;
        m_assumed_blockchain_size = 4;
        m_assumed_chain_state_size = 3;

        nBIP44ID = (int)WithHardenedBit(44);
        nModifierInterval = 10 * 60;
        nStakeMinConfirmations = 225;
        nTargetSpacing = 120;
        nTargetTimespan = 24 * 60;

        // Genesis block - simple coinbase with single output
        genesis = CreateGenesisBlock(1700000000, 1, 0x207fffff, 1, 50 * COIN);
        consensus.hashGenesisBlock = genesis.GetHash();

        // No seeds, no fixed seeds, no checkpoints for a clean fork
        vSeeds.clear();
        vFixedSeeds.clear();

        base58Prefixes[PUBKEY_ADDRESS]     = {0x38}; // B
        base58Prefixes[SCRIPT_ADDRESS]     = {0x3c};
        base58Prefixes[PUBKEY_ADDRESS_256] = {0x39};
        base58Prefixes[SCRIPT_ADDRESS_256] = {0x3d};
        base58Prefixes[SECRET_KEY]         = {0x6c};
        base58Prefixes[EXT_PUBLIC_KEY]     = {0x69, 0x6e, 0x82, 0xd1};
        base58Prefixes[EXT_SECRET_KEY]     = {0x8f, 0x1d, 0xae, 0xb8};
        base58Prefixes[STEALTH_ADDRESS]    = {0x14};
        base58Prefixes[EXT_KEY_HASH]       = {0x4b};
        base58Prefixes[EXT_ACC_HASH]       = {0x17};
        base58Prefixes[EXT_PUBLIC_KEY_BTC] = {0x04, 0x88, 0xB2, 0x1E};
        base58Prefixes[EXT_SECRET_KEY_BTC] = {0x04, 0x88, 0xAD, 0xE4};

        bech32Prefixes[PUBKEY_ADDRESS].assign       ("bv",(const char*)"bv"+2);
        bech32Prefixes[SCRIPT_ADDRESS].assign       ("bs",(const char*)"bs"+2);
        bech32Prefixes[PUBKEY_ADDRESS_256].assign   ("bl",(const char*)"bl"+2);
        bech32Prefixes[SCRIPT_ADDRESS_256].assign   ("bj",(const char*)"bj"+2);
        bech32Prefixes[SECRET_KEY].assign           ("bx",(const char*)"bx"+2);
        bech32Prefixes[EXT_PUBLIC_KEY].assign       ("bep",(const char*)"bep"+3);
        bech32Prefixes[EXT_SECRET_KEY].assign       ("bex",(const char*)"bex"+3);
        bech32Prefixes[STEALTH_ADDRESS].assign      ("bst",(const char*)"bst"+2);
        bech32Prefixes[EXT_KEY_HASH].assign         ("bek",(const char*)"bek"+3);
        bech32Prefixes[EXT_ACC_HASH].assign         ("bea",(const char*)"bea"+3);
        bech32Prefixes[STAKE_ONLY_PKADDR].assign    ("bcs",(const char*)"bcs"+3);

        bech32_hrp = "bv";

        fDefaultConsistencyChecks = false;
        m_is_mockable_chain = false;

        checkpointData = {};

        m_assumeutxo_data = {};

        chainTxData = ChainTxData{0, 0, 0};
    }
};

/**
 * Testnet: public test network.
 */
class CTestNetParams : public CChainParams {
public:
    CTestNetParams() {
        m_chain_type = ChainType::TESTNET;
        consensus.signet_blocks = false;
        consensus.signet_challenge.clear();
        consensus.nSubsidyHalvingInterval = 210000;
        consensus.BIP34Height = 0;
        consensus.BIP65Height = 0;
        consensus.BIP66Height = 0;
        consensus.CSVHeight = 1;
        consensus.SegwitHeight = 0;
        consensus.MinBIP9WarningHeight = 0;

        consensus.OpIsCoinstakeTime = 0;
        consensus.fAllowOpIsCoinstakeWithP2PKH = true;
        consensus.nPaidSmsgTime = 0;
        consensus.smsg_fee_time = 0;
        consensus.bulletproof_time = 0;
        consensus.rct_time = 0;
        consensus.smsg_difficulty_time = 0;
        consensus.exploit_fix_1_time = 0;
        consensus.clamp_tx_version_time = 0;
        consensus.m_taproot_time = 0;

        consensus.smsg_fee_period = 5040;
        consensus.smsg_fee_funding_tx_per_k = 200000;
        consensus.smsg_fee_msg_per_day_per_k = 50000;
        consensus.smsg_fee_max_delta_percent = 43;
        consensus.smsg_min_difficulty = 0x1effffff;
        consensus.smsg_difficulty_max_delta = 0xffff;

        consensus.powLimit = uint256S("00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        consensus.nPowTargetTimespan = 14 * 24 * 60 * 60;
        consensus.nPowTargetSpacing = 10 * 60;
        consensus.fPowAllowMinDifficultyBlocks = true;
        consensus.fPowNoRetargeting = false;
        consensus.nRuleChangeActivationThreshold = 1512;
        consensus.nMinerConfirmationWindow = 2016;

        // DigiByte MultiShield multi-algo parameters
        consensus.initialTarget[ALGO_SHA256D] = uint256S("00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        consensus.initialTarget[ALGO_SCRYPT] = uint256S("00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        consensus.initialTarget[ALGO_GHOSTRIDER] = uint256S("00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        consensus.initialTarget[ALGO_VERTHASH] = uint256S("00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        consensus.fEasyPow = false;

        consensus.nTargetTimespan = 14 * 24 * 60 * 60;
        consensus.nTargetSpacing = 10 * 60;
        consensus.nInterval = consensus.nPowTargetTimespan / consensus.nPowTargetSpacing;
        consensus.nDiffChangeTarget = 0;
        consensus.nTargetTimespanRe = 14 * 24 * 60 * 60;
        consensus.nTargetSpacingRe = 10 * 60;
        consensus.nIntervalRe = consensus.nTargetTimespanRe / consensus.nTargetSpacingRe;
        consensus.patchBlockRewardDuration = 0;
        consensus.patchBlockRewardDuration2 = 0;

        consensus.nAveragingInterval = 10;
        consensus.multiAlgoTargetSpacing = 60;
        consensus.multiAlgoTargetSpacingV4 = 60;
        consensus.nAveragingTargetTimespan = consensus.nAveragingInterval * consensus.multiAlgoTargetSpacing;
        consensus.nAveragingTargetTimespanV4 = consensus.nAveragingInterval * consensus.multiAlgoTargetSpacingV4;

        consensus.nMaxAdjustDown = 50;
        consensus.nMaxAdjustUp = 100;
        consensus.nMaxAdjustDown = 50;
        consensus.nMaxAdjustUp = 100;
        consensus.nMaxAdjustDownV4 = 50;
        consensus.nMaxAdjustUpV4 = 100;

        consensus.nMinActualTimespan = consensus.nAveragingTargetTimespan * (100 - consensus.nMaxAdjustUp) / 100;
        consensus.nMaxActualTimespan = consensus.nAveragingTargetTimespan * (100 + consensus.nMaxAdjustDown) / 100;
        consensus.nMinActualTimespanV3 = consensus.nAveragingTargetTimespan * (100 - consensus.nMaxAdjustUp) / 100;
        consensus.nMaxActualTimespanV3 = consensus.nAveragingTargetTimespan * (100 + consensus.nMaxAdjustDown) / 100;
        consensus.nMinActualTimespanV4 = consensus.nAveragingTargetTimespanV4 * (100 - consensus.nMaxAdjustUpV4) / 100;
        consensus.nMaxActualTimespanV4 = consensus.nAveragingTargetTimespanV4 * (100 + consensus.nMaxAdjustDownV4) / 100;

        consensus.nLocalTargetAdjustment = 6;
        consensus.nLocalDifficultyAdjustment = 6;

        consensus.multiAlgoDiffChangeTarget = 0;
        consensus.alwaysUpdateDiffChangeTarget = 100;
        consensus.workComputationChangeTarget = 2000;
        consensus.algoSwapChangeTarget = 0;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].min_activation_height = 0;

        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].bit = 2;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nStartTime = Consensus::BIP9Deployment::ALWAYS_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].min_activation_height = 0;

        consensus.nMinimumChainWork = uint256{};
        consensus.defaultAssumeValid = uint256{};

        consensus.nMinRCTOutputDepth = 12;

        pchMessageStart[0] = 0x0b;
        pchMessageStart[1] = 0x11;
        pchMessageStart[2] = 0x09;
        pchMessageStart[3] = 0x07;
        nDefaultPort = 37000;
        nPruneAfterHeight = 1000;
        m_assumed_blockchain_size = 2;
        m_assumed_chain_state_size = 1;

        nBIP44ID = (int)WithHardenedBit(1);
        nModifierInterval = 10 * 60;
        nStakeMinConfirmations = 225;
        nTargetSpacing = 120;
        nTargetTimespan = 24 * 60;

        genesis = CreateGenesisBlock(1700000000, 1, 0x207fffff, 1, 50 * COIN);
        consensus.hashGenesisBlock = genesis.GetHash();

        vFixedSeeds.clear();
        vSeeds.clear();

        base58Prefixes[PUBKEY_ADDRESS]     = {0x76};
        base58Prefixes[SCRIPT_ADDRESS]     = {0x7a};
        base58Prefixes[PUBKEY_ADDRESS_256] = {0x77};
        base58Prefixes[SCRIPT_ADDRESS_256] = {0x7b};
        base58Prefixes[SECRET_KEY]         = {0x2e};
        base58Prefixes[EXT_PUBLIC_KEY]     = {0xe1, 0x42, 0x78, 0x00};
        base58Prefixes[EXT_SECRET_KEY]     = {0x04, 0x88, 0x94, 0x78};
        base58Prefixes[STEALTH_ADDRESS]    = {0x15};
        base58Prefixes[EXT_KEY_HASH]       = {0x89};
        base58Prefixes[EXT_ACC_HASH]       = {0x53};
        base58Prefixes[EXT_PUBLIC_KEY_BTC] = {0x04, 0x35, 0x87, 0xCF};
        base58Prefixes[EXT_SECRET_KEY_BTC] = {0x04, 0x35, 0x83, 0x94};

        bech32Prefixes[PUBKEY_ADDRESS].assign       ("tbv",(const char*)"tbv"+3);
        bech32Prefixes[SCRIPT_ADDRESS].assign       ("tbs",(const char*)"tbs"+3);
        bech32Prefixes[PUBKEY_ADDRESS_256].assign   ("tbl",(const char*)"tbl"+3);
        bech32Prefixes[SCRIPT_ADDRESS_256].assign   ("tbj",(const char*)"tbj"+3);
        bech32Prefixes[SECRET_KEY].assign           ("tbx",(const char*)"tbx"+3);
        bech32Prefixes[EXT_PUBLIC_KEY].assign       ("tbep",(const char*)"tbep"+4);
        bech32Prefixes[EXT_SECRET_KEY].assign       ("tbex",(const char*)"tbex"+4);
        bech32Prefixes[STEALTH_ADDRESS].assign      ("tbst",(const char*)"tbst"+3);
        bech32Prefixes[EXT_KEY_HASH].assign         ("tbek",(const char*)"tbek"+4);
        bech32Prefixes[EXT_ACC_HASH].assign         ("tbea",(const char*)"tbea"+4);
        bech32Prefixes[STAKE_ONLY_PKADDR].assign    ("tbcs",(const char*)"tbcs"+4);

        bech32_hrp = "tbv";

        vFixedSeeds.clear();
        vSeeds.clear();

        fDefaultConsistencyChecks = false;
        m_is_mockable_chain = false;

        checkpointData = {};

        m_assumeutxo_data = {};

        chainTxData = ChainTxData{0, 0, 0};
    }
};

/**
 * Signet: test network with an additional consensus parameter (see BIP325).
 */
class SigNetParams : public CChainParams {
public:
    explicit SigNetParams(const SigNetOptions& options)
    {
        std::vector<uint8_t> bin;
        vSeeds.clear();

        if (!options.challenge) {
            bin = ParseHex("512103ad5e0edad18cb1f0fc0d28a3d4f1f3e445640337489abb10404f2d1e086be430210359ef5021964fe22d6f8e05b2463c9540ce96883fe3b278760f048f5189f2e6c452ae");
            consensus.nMinimumChainWork = uint256S("0x00000000000000000000000000000000000000000000000000000206e86f08e8");
            consensus.defaultAssumeValid = uint256S("0x0000000870f15246ba23c16e370a7ffb1fc8a3dcf8cb4492882ed4b0e3d4cd26");
            m_assumed_blockchain_size = 1;
            m_assumed_chain_state_size = 0;
            chainTxData = ChainTxData{
                .nTime    = 1706331472,
                .nTxCount = 2425380,
                .dTxRate  = 0.008277759863833788,
            };
        } else {
            bin = *options.challenge;
            consensus.nMinimumChainWork = uint256{};
            consensus.defaultAssumeValid = uint256{};
            m_assumed_blockchain_size = 0;
            m_assumed_chain_state_size = 0;
            chainTxData = ChainTxData{0, 0, 0};
        }

        if (options.seeds) {
            vSeeds = *options.seeds;
        }

        m_chain_type = ChainType::SIGNET;
        consensus.signet_blocks = true;
        consensus.signet_challenge.assign(bin.begin(), bin.end());
        consensus.nSubsidyHalvingInterval = 210000;
        consensus.BIP34Height = 1;
        consensus.BIP34Hash = uint256{};
        consensus.BIP65Height = 1;
        consensus.BIP66Height = 1;
        consensus.CSVHeight = 1;
        consensus.SegwitHeight = 1;
        consensus.nPowTargetTimespan = 14 * 24 * 60 * 60;
        consensus.nPowTargetSpacing = 10 * 60;
        consensus.fPowAllowMinDifficultyBlocks = false;
        consensus.fPowNoRetargeting = false;
        consensus.nRuleChangeActivationThreshold = 1815;
        consensus.nMinerConfirmationWindow = 2016;
        consensus.MinBIP9WarningHeight = 0;
        consensus.powLimit = uint256S("00000377ae000000000000000000000000000000000000000000000000000000");

        // DigiByte MultiShield multi-algo parameters
        consensus.initialTarget[ALGO_SHA256D] = uint256S("00000377ae000000000000000000000000000000000000000000000000000000");
        consensus.initialTarget[ALGO_SCRYPT] = uint256S("00000377ae000000000000000000000000000000000000000000000000000000");
        consensus.initialTarget[ALGO_GHOSTRIDER] = uint256S("00000377ae000000000000000000000000000000000000000000000000000000");
        consensus.initialTarget[ALGO_VERTHASH] = uint256S("00000377ae000000000000000000000000000000000000000000000000000000");
        consensus.fEasyPow = false;

        consensus.nTargetTimespan = 14 * 24 * 60 * 60;
        consensus.nTargetSpacing = 10 * 60;
        consensus.nInterval = consensus.nPowTargetTimespan / consensus.nPowTargetSpacing;
        consensus.nDiffChangeTarget = 0;
        consensus.nTargetTimespanRe = 14 * 24 * 60 * 60;
        consensus.nTargetSpacingRe = 10 * 60;
        consensus.nIntervalRe = consensus.nTargetTimespanRe / consensus.nTargetSpacingRe;
        consensus.patchBlockRewardDuration = 0;
        consensus.patchBlockRewardDuration2 = 0;

        consensus.nAveragingInterval = 10;
        consensus.multiAlgoTargetSpacing = 60;
        consensus.multiAlgoTargetSpacingV4 = 60;
        consensus.nAveragingTargetTimespan = consensus.nAveragingInterval * consensus.multiAlgoTargetSpacing;
        consensus.nAveragingTargetTimespanV4 = consensus.nAveragingInterval * consensus.multiAlgoTargetSpacingV4;

        consensus.nMaxAdjustDown = 50;
        consensus.nMaxAdjustUp = 100;
        consensus.nMaxAdjustDown = 50;
        consensus.nMaxAdjustUp = 100;
        consensus.nMaxAdjustDownV4 = 50;
        consensus.nMaxAdjustUpV4 = 100;

        consensus.nMinActualTimespan = consensus.nAveragingTargetTimespan * (100 - consensus.nMaxAdjustUp) / 100;
        consensus.nMaxActualTimespan = consensus.nAveragingTargetTimespan * (100 + consensus.nMaxAdjustDown) / 100;
        consensus.nMinActualTimespanV3 = consensus.nAveragingTargetTimespan * (100 - consensus.nMaxAdjustUp) / 100;
        consensus.nMaxActualTimespanV3 = consensus.nAveragingTargetTimespan * (100 + consensus.nMaxAdjustDown) / 100;
        consensus.nMinActualTimespanV4 = consensus.nAveragingTargetTimespanV4 * (100 - consensus.nMaxAdjustUpV4) / 100;
        consensus.nMaxActualTimespanV4 = consensus.nAveragingTargetTimespanV4 * (100 + consensus.nMaxAdjustDownV4) / 100;

        consensus.nLocalTargetAdjustment = 6;
        consensus.nLocalDifficultyAdjustment = 6;

        consensus.multiAlgoDiffChangeTarget = 0;
        consensus.alwaysUpdateDiffChangeTarget = 100;
        consensus.workComputationChangeTarget = 2000;
        consensus.algoSwapChangeTarget = 0;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].min_activation_height = 0;

        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].bit = 2;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nStartTime = Consensus::BIP9Deployment::ALWAYS_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].min_activation_height = 0;

        HashWriter h{};
        h << consensus.signet_challenge;
        uint256 hash = h.GetHash();
        std::copy_n(hash.begin(), 4, pchMessageStart.begin());

        nDefaultPort = 37000;
        nPruneAfterHeight = 1000;

        genesis = CreateGenesisBlock(1700000000, 1, 0x1e0377ae, 1, 50 * COIN);
        consensus.hashGenesisBlock = genesis.GetHash();

        vFixedSeeds.clear();

        base58Prefixes[PUBKEY_ADDRESS] = std::vector<unsigned char>(1,111);
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<unsigned char>(1,196);
        base58Prefixes[SECRET_KEY] =     std::vector<unsigned char>(1,239);
        base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0x35, 0x87, 0xCF};
        base58Prefixes[EXT_SECRET_KEY] = {0x04, 0x35, 0x83, 0x94};

        bech32_hrp = "tb";

        fDefaultConsistencyChecks = false;
        m_is_mockable_chain = false;
    }
};

/**
 * Regression test: intended for private networks only.
 */
class CRegTestParams : public CChainParams {
public:
    explicit CRegTestParams(const RegTestOptions& opts)
    {
        m_chain_type = ChainType::REGTEST;
        consensus.signet_blocks = false;
        consensus.signet_challenge.clear();
        consensus.nSubsidyHalvingInterval = 150;
        consensus.BIP34Height = 1;
        consensus.BIP34Hash = uint256();
        consensus.BIP65Height = 1;
        consensus.BIP66Height = 1;
        consensus.CSVHeight = 1;
        consensus.SegwitHeight = 0;
        consensus.MinBIP9WarningHeight = 0;

        consensus.OpIsCoinstakeTime = 0;
        consensus.fAllowOpIsCoinstakeWithP2PKH = false;
        consensus.nPaidSmsgTime = 0;
        consensus.smsg_fee_time = 0;
        consensus.bulletproof_time = 0;
        consensus.rct_time = 0;
        consensus.smsg_difficulty_time = 0;
        consensus.clamp_tx_version_time = 0;
        consensus.m_taproot_time = 0;

        consensus.smsg_fee_period = 50;
        consensus.smsg_fee_funding_tx_per_k = 200000;
        consensus.smsg_fee_msg_per_day_per_k = 50000;
        consensus.smsg_fee_max_delta_percent = 4300;
        consensus.smsg_min_difficulty = 0x1f0fffff;
        consensus.smsg_difficulty_max_delta = 0xffff;

        consensus.powLimit = uint256S("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        consensus.nPowTargetTimespan = 14 * 24 * 60 * 60;
        consensus.nPowTargetSpacing = 10 * 60;
        consensus.fPowAllowMinDifficultyBlocks = true;
        consensus.fPowNoRetargeting = true;
        consensus.nRuleChangeActivationThreshold = 108;
        consensus.nMinerConfirmationWindow = 144;

        // DigiByte MultiShield multi-algo parameters
        consensus.initialTarget[ALGO_SHA256D] = uint256S("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        consensus.initialTarget[ALGO_SCRYPT] = uint256S("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        consensus.initialTarget[ALGO_GHOSTRIDER] = uint256S("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        consensus.initialTarget[ALGO_VERTHASH] = uint256S("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        consensus.fEasyPow = true;

        consensus.nTargetTimespan = 14 * 24 * 60 * 60;
        consensus.nTargetSpacing = 10 * 60;
        consensus.nInterval = consensus.nPowTargetTimespan / consensus.nPowTargetSpacing;
        consensus.nDiffChangeTarget = 0;
        consensus.nTargetTimespanRe = 14 * 24 * 60 * 60;
        consensus.nTargetSpacingRe = 10 * 60;
        consensus.nIntervalRe = consensus.nTargetTimespanRe / consensus.nTargetSpacingRe;
        consensus.patchBlockRewardDuration = 0;
        consensus.patchBlockRewardDuration2 = 0;

        consensus.nAveragingInterval = 10;
        consensus.multiAlgoTargetSpacing = 60;
        consensus.multiAlgoTargetSpacingV4 = 60;
        consensus.nAveragingTargetTimespan = consensus.nAveragingInterval * consensus.multiAlgoTargetSpacing;
        consensus.nAveragingTargetTimespanV4 = consensus.nAveragingInterval * consensus.multiAlgoTargetSpacingV4;

        consensus.nMaxAdjustDown = 50;
        consensus.nMaxAdjustUp = 100;
        consensus.nMaxAdjustDown = 50;
        consensus.nMaxAdjustUp = 100;
        consensus.nMaxAdjustDownV4 = 50;
        consensus.nMaxAdjustUpV4 = 100;

        consensus.nMinActualTimespan = consensus.nAveragingTargetTimespan * (100 - consensus.nMaxAdjustUp) / 100;
        consensus.nMaxActualTimespan = consensus.nAveragingTargetTimespan * (100 + consensus.nMaxAdjustDown) / 100;
        consensus.nMinActualTimespanV3 = consensus.nAveragingTargetTimespan * (100 - consensus.nMaxAdjustUp) / 100;
        consensus.nMaxActualTimespanV3 = consensus.nAveragingTargetTimespan * (100 + consensus.nMaxAdjustDown) / 100;
        consensus.nMinActualTimespanV4 = consensus.nAveragingTargetTimespanV4 * (100 - consensus.nMaxAdjustUpV4) / 100;
        consensus.nMaxActualTimespanV4 = consensus.nAveragingTargetTimespanV4 * (100 + consensus.nMaxAdjustDownV4) / 100;

        consensus.nLocalTargetAdjustment = 6;
        consensus.nLocalDifficultyAdjustment = 6;

        consensus.multiAlgoDiffChangeTarget = 0;
        consensus.alwaysUpdateDiffChangeTarget = 100;
        consensus.workComputationChangeTarget = 2000;
        consensus.algoSwapChangeTarget = 0;

        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = 0;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].min_activation_height = 0;

        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].bit = 2;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nStartTime = Consensus::BIP9Deployment::ALWAYS_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].min_activation_height = 0;

        consensus.nMinimumChainWork = uint256{};
        consensus.defaultAssumeValid = uint256{};

        consensus.nMinRCTOutputDepth = 2;

        pchMessageStart[0] = 0xfa;
        pchMessageStart[1] = 0xbf;
        pchMessageStart[2] = 0xb5;
        pchMessageStart[3] = 0xda;
        nDefaultPort = 37000;
        nBIP44ID = (int)WithHardenedBit(1);

        nModifierInterval = 2 * 60;
        nStakeMinConfirmations = 12;
        nTargetSpacing = 5;
        nTargetTimespan = 16 * 60;
        nStakeTimestampMask = 0;

        genesis = CreateGenesisBlock(1700000000, 1, 0x207fffff, 1, 50 * COIN);
        consensus.hashGenesisBlock = genesis.GetHash();

        vFixedSeeds.clear();
        vSeeds.clear();
        vSeeds.emplace_back("dummySeed.invalid.");

        fDefaultConsistencyChecks = true;
        m_is_mockable_chain = true;

        checkpointData = {};

        m_assumeutxo_data = {};

        base58Prefixes[PUBKEY_ADDRESS]     = {0x76};
        base58Prefixes[SCRIPT_ADDRESS]     = {0x7a};
        base58Prefixes[PUBKEY_ADDRESS_256] = {0x77};
        base58Prefixes[SCRIPT_ADDRESS_256] = {0x7b};
        base58Prefixes[SECRET_KEY]         = {0x2e};
        base58Prefixes[EXT_PUBLIC_KEY]     = {0xe1, 0x42, 0x78, 0x00};
        base58Prefixes[EXT_SECRET_KEY]     = {0x04, 0x88, 0x94, 0x78};
        base58Prefixes[STEALTH_ADDRESS]    = {0x15};
        base58Prefixes[EXT_KEY_HASH]       = {0x89};
        base58Prefixes[EXT_ACC_HASH]       = {0x53};
        base58Prefixes[EXT_PUBLIC_KEY_BTC] = {0x04, 0x35, 0x87, 0xCF};
        base58Prefixes[EXT_SECRET_KEY_BTC] = {0x04, 0x35, 0x83, 0x94};

        bech32Prefixes[PUBKEY_ADDRESS].assign       ("rtbv",(const char*)"rtbv"+4);
        bech32Prefixes[SCRIPT_ADDRESS].assign       ("rtbs",(const char*)"rtbs"+4);
        bech32Prefixes[PUBKEY_ADDRESS_256].assign   ("rtbl",(const char*)"rtbl"+4);
        bech32Prefixes[SCRIPT_ADDRESS_256].assign   ("rtbj",(const char*)"rtbj"+4);
        bech32Prefixes[SECRET_KEY].assign           ("rtbx",(const char*)"rtbx"+4);
        bech32Prefixes[EXT_PUBLIC_KEY].assign       ("rtbep",(const char*)"rtbep"+5);
        bech32Prefixes[EXT_SECRET_KEY].assign       ("rtbex",(const char*)"rtbex"+5);
        bech32Prefixes[STEALTH_ADDRESS].assign      ("rtbst",(const char*)"rtbst"+4);
        bech32Prefixes[EXT_KEY_HASH].assign         ("rtbek",(const char*)"rtbek"+5);
        bech32Prefixes[EXT_ACC_HASH].assign         ("rtbea",(const char*)"rtbea"+5);
        bech32Prefixes[STAKE_ONLY_PKADDR].assign    ("rtbcs",(const char*)"rtbcs"+5);

        bech32_hrp = "rtbv";

        chainTxData = ChainTxData{0, 0, 0};
    }
};

std::unique_ptr<CChainParams> CChainParams::SigNet(const SigNetOptions& options)
{
    return std::make_unique<SigNetParams>(options);
}

std::unique_ptr<CChainParams> CChainParams::RegTest(const RegTestOptions& options)
{
    return std::make_unique<CRegTestParams>(options);
}

std::unique_ptr<CChainParams> CChainParams::Main()
{
    return std::make_unique<CMainParams>();
}

std::unique_ptr<CChainParams> CChainParams::TestNet()
{
    return std::make_unique<CTestNetParams>();
}

std::vector<int> CChainParams::GetAvailableSnapshotHeights() const
{
    std::vector<int> heights;
    heights.reserve(m_assumeutxo_data.size());

    for (const auto& data : m_assumeutxo_data) {
        heights.emplace_back(data.height);
    }
    return heights;
}

std::optional<ChainType> GetNetworkForMagic(const MessageStartChars& message)
{
    const auto mainnet_msg = CChainParams::Main()->MessageStart();
    const auto testnet_msg = CChainParams::TestNet()->MessageStart();
    const auto regtest_msg = CChainParams::RegTest({})->MessageStart();
    const auto signet_msg = CChainParams::SigNet({})->MessageStart();

    if (std::equal(message.begin(), message.end(), mainnet_msg.data())) {
        return ChainType::MAIN;
    } else if (std::equal(message.begin(), message.end(), testnet_msg.data())) {
        return ChainType::TESTNET;
    } else if (std::equal(message.begin(), message.end(), regtest_msg.data())) {
        return ChainType::REGTEST;
    } else if (std::equal(message.begin(), message.end(), signet_msg.data())) {
        return ChainType::SIGNET;
    }
    return std::nullopt;
}
