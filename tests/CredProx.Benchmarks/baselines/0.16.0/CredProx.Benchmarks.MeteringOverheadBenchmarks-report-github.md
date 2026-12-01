```

BenchmarkDotNet v0.15.8, Linux Ubuntu 26.04.1 LTS (Resolute Raccoon)
Intel Core i9-10900KF CPU 3.70GHz (Max: 0.80GHz), 1 CPU, 20 logical and 10 physical cores
.NET SDK 10.0.115
  [Host]     : .NET 10.0.15 (10.0.15, 10.0.1526.53008), X64 RyuJIT x86-64-v3
  Job-WDNCLO : .NET 10.0.15 (10.0.15, 10.0.1526.53008), X64 RyuJIT x86-64-v3

IterationCount=15  IterationTime=250ms  LaunchCount=1  
WarmupCount=5  

```
| Method        | Mean      | Error     | StdDev    | Ratio | RatioSD | Gen0   | Allocated | Alloc Ratio |
|-------------- |----------:|----------:|----------:|------:|--------:|-------:|----------:|------------:|
| PlainYarp     |  74.01 μs |  3.883 μs |  3.632 μs |  1.00 |    0.07 | 0.3141 |   5.78 KB |        1.00 |
| OpsNoMetering |  99.13 μs |  5.964 μs |  5.579 μs |  1.34 |    0.10 | 0.8333 |  10.83 KB |        1.87 |
| Metered       | 154.99 μs | 34.165 μs | 31.958 μs |  2.10 |    0.43 |      - |  11.17 KB |        1.93 |
| MeteredUsage  | 127.21 μs | 21.202 μs | 19.832 μs |  1.72 |    0.27 | 2.0492 |   20.3 KB |        3.51 |
