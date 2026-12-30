```

BenchmarkDotNet v0.15.8, Linux Ubuntu 26.04.1 LTS (Resolute Raccoon)
Intel Core i9-10900KF CPU 3.70GHz (Max: 3.90GHz), 1 CPU, 20 logical and 10 physical cores
.NET SDK 11.0.101
  [Host]     : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3
  Job-WDNCLO : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3

IterationCount=15  IterationTime=250ms  LaunchCount=1  
WarmupCount=5  

```
| Method        | Mean     | Error    | StdDev   | Ratio | RatioSD | Gen0   | Allocated | Alloc Ratio |
|-------------- |---------:|---------:|---------:|------:|--------:|-------:|----------:|------------:|
| PlainYarp     | 168.7 μs | 35.26 μs | 32.98 μs |  1.04 |    0.27 |      - |    5.8 KB |        1.00 |
| OpsNoMetering | 222.2 μs | 48.44 μs | 45.31 μs |  1.36 |    0.37 |      - |  10.84 KB |        1.87 |
| Metered       | 185.9 μs | 35.53 μs | 33.24 μs |  1.14 |    0.29 |      - |  11.17 KB |        1.93 |
| MeteredUsage  | 207.6 μs | 39.83 μs | 37.25 μs |  1.27 |    0.32 | 1.5244 |   20.3 KB |        3.50 |
