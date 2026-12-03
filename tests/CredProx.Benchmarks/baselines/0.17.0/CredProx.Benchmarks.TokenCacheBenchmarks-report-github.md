```

BenchmarkDotNet v0.15.8, Linux Ubuntu 26.04.1 LTS (Resolute Raccoon)
Intel Core i9-10900KF CPU 3.70GHz (Max: 4.90GHz), 1 CPU, 20 logical and 10 physical cores
.NET SDK 10.0.115
  [Host]     : .NET 10.0.15 (10.0.15, 10.0.1526.53008), X64 RyuJIT x86-64-v3
  Job-WDNCLO : .NET 10.0.15 (10.0.15, 10.0.1526.53008), X64 RyuJIT x86-64-v3

IterationCount=15  IterationTime=250ms  LaunchCount=1  
WarmupCount=5  

```
| Method       | Mean            | Error        | StdDev       | Ratio     | RatioSD | Allocated | Alloc Ratio |
|------------- |----------------:|-------------:|-------------:|----------:|--------:|----------:|------------:|
| CacheHit     |        52.54 ns |     0.185 ns |     0.173 ns |      1.00 |    0.00 |         - |          NA |
| SingleFlight | 1,109,871.84 ns | 8,986.455 ns | 8,405.936 ns | 21,122.75 |  168.92 |   23217 B |          NA |
