#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

void ProbeEnv(void);
void ProbeReach(void);
void ProbeVNLink(void);
void ProbeVNLinkRace(void);
void ProbeNECP(void);
void ProbeAgentStart(void);
void ProbeAgentQueue(void);
void ProbeAgentServe(int port);
void ProbeANEPath(void);
void ProbeDumpFrameworks(void);
void ProbeJPEG_Selectors(void);
void ProbeJPEG_Sweep(void);

void ProbeGPUEnv(void);
void ProbeGPUPressure(void);
void ProbeGPUUAFChurn(void);
void ProbeGPUPurgeEvict(void);

void ProbeMetal_Env(void);
void ProbeF1OOB(void);
void ProbeIOGPU_Race(void);
void ProbeVT_Encode(void);
void ProbeVT_Dims(void);
void ProbeVT_Prepare(void);
void ProbeVT_BigFrame(void);
void ProbeVT_MVHEVC(void);
void ProbeVT_Props(void);
void ProbeVT_PS(void);
void ProbeVT_PS10(void);
void ProbeVT_PS11(void);
void ProbeVT_PS11_63(void);
void ProbeVT_PS12(void);
void ProbeVT_PS11_HD(void);
void ProbeVT_PS11_Prep(void);
void ProbeVT_PS11_Teardown(void);
void ProbeVT_PS11_HD_Exit(void);
void ProbeVT_PS11_64_Exit(void);
void ProbeVT_PS11_HD_Keep(void);
void ProbeVT_PS11_64_Keep(void);
void ProbeVT_PS11_720_Exit(void);
void ProbeVT_PS11_1080_12_Exit(void);
void ProbeVT_PS11_1080_21_Exit(void);
void ProbeVT_PS11_1080_NTL8_Exit(void);
void ProbeVT_PS11_1080_Odd_Exit(void);
void ProbeVT_PS11_1080_Odd2_Exit(void);
void ProbeVT_PS11_1080_Odd3_Exit(void);
void ProbeVT_PS11_1080_Odd4_Exit(void);
void ProbeVT_PS11_1080_Odd5_Exit(void);
void ProbeVT_PS11_1080_20_Exit(void);
void ProbeVT_PS11_1080_10_Check(void);
void ProbeVT_PS11_1080_21_Check(void);
void ProbeVT_LayerCfg(void);
void ProbeVT_MCTF(void);
void ProbeVT_Aux(void);
void ProbeInfoLeak(void);

void ProbeAVD_Decode(void);

void ProbeAVE_Open(void);
void ProbeAVE_Params(void);

void ProbeANE_Load(void);
void ProbeANE_TextKernel(void);
void ProbeANE_TextANE(void);
void ProbeANE_FVMLibKernel(void);
void ProbeANE_AllKernel(void);

void ProbeIOSurface_Smoke(void);
void ProbeIOSurface_UAF(void);
void ProbeIOSurface_Spray(void);

void ProbeIGMP_Open(void);
void ProbeIGMP_UAF(void);

void ProbeSpec_Open(void);
void ProbeSpec_Revoke(void);

void ProbeScaler_Safe(void);
void ProbeScaler_Tile(void);
void ProbeScaler_Full(void);
void ProbeScaler_Repro(void);
void ProbeScaler_Crop(void);
void ProbeScaler_OOB(void);
void ProbeScaler_Compressed(void);
void ProbeScaler_TileExt(void);
void ProbeScaler_OvfA(void);
void ProbeScaler_Sync(void);
void ProbeScaler_Shape(void);
void ProbeScaler_AliasA(void);
void ProbeScaler_AliasB(void);

NS_ASSUME_NONNULL_END
