#ifndef CONTEXT_H
#define CONTEXT_H

typedef enum
{
    THREAT_LOW,
    THREAT_MEDIUM,
    THREAT_HIGH,
    THREAT_CRITICAL
} ThreatLevel;

typedef enum
{
    NETWORK_GOOD,
    NETWORK_MODERATE,
    NETWORK_POOR
} NetworkCondition;

typedef enum
{
    CPU_LOW,
    CPU_MEDIUM,
    CPU_HIGH
} CpuLoad;

typedef enum
{
    DEVICE_SERVER,
    DEVICE_DESKTOP,
    DEVICE_LAPTOP,
    DEVICE_MOBILE,
    DEVICE_IOT
} DeviceType;

typedef struct
{
    ThreatLevel threat;
    NetworkCondition network;
    CpuLoad cpu;
    DeviceType device;
    /* entry 037 (N13): quantitative link description for the
     * transport-aware ADE; 0 = unknown (budget check off) */
    unsigned link_kbps;      /* bits per millisecond */
    unsigned link_rtt_ms;
} SystemContext;

#endif