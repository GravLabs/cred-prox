```

BenchmarkDotNet v0.15.8, Linux Ubuntu 26.04.1 LTS (Resolute Raccoon)
Intel Core i9-10900KF CPU 3.70GHz (Max: 3.89GHz), 1 CPU, 20 logical and 10 physical cores
.NET SDK 11.0.101
  [Host]     : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3
  Job-WDNCLO : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3

IterationCount=15  IterationTime=250ms  LaunchCount=1  
WarmupCount=5  

```
| Method        | Mean     | Error    | StdDev   | Ratio | RatioSD | Gen0   | Allocated | Alloc Ratio |
|-------------- |---------:|---------:|---------:|------:|--------:|-------:|----------:|------------:|
| PlainYarp     | 104.1 μs |  7.40 μs |  6.92 μs |  1.00 |    0.09 | 0.5165 |    5.8 KB |        1.00 |
| OpsNoMetering | 236.4 μs | 52.97 μs | 49.55 μs |  2.28 |    0.49 |      - |  10.84 KB |        1.87 |
| Metered       | 188.6 μs | 38.14 μs | 35.67 μs |  1.82 |    0.35 |      - |  11.18 KB |        1.93 |
| MeteredUsage  | 164.1 μs | 27.54 μs | 25.76 μs |  1.58 |    0.26 | 1.2019 |  20.32 KB |        3.51 |
