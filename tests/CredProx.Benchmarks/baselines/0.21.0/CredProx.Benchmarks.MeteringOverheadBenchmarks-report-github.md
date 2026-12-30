```

BenchmarkDotNet v0.15.8, Linux Ubuntu 26.04.1 LTS (Resolute Raccoon)
Intel Core i9-10900KF CPU 3.70GHz (Max: 4.00GHz), 1 CPU, 20 logical and 10 physical cores
.NET SDK 11.0.101
  [Host]     : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3
  Job-WDNCLO : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3

IterationCount=15  IterationTime=250ms  LaunchCount=1  
WarmupCount=5  

```
| Method        | Mean     | Error    | StdDev   | Ratio | RatioSD | Gen0   | Allocated | Alloc Ratio |
|-------------- |---------:|---------:|---------:|------:|--------:|-------:|----------:|------------:|
| PlainYarp     | 181.0 μs | 35.82 μs | 33.51 μs |  1.03 |    0.26 |      - |   5.79 KB |        1.00 |
| OpsNoMetering | 237.2 μs | 48.52 μs | 45.39 μs |  1.35 |    0.34 |      - |  10.89 KB |        1.88 |
| Metered       | 282.3 μs | 70.34 μs | 65.80 μs |  1.61 |    0.46 |      - |  11.23 KB |        1.94 |
| MeteredUsage  | 155.8 μs | 13.00 μs | 12.16 μs |  0.89 |    0.17 | 1.8382 |   20.3 KB |        3.51 |
