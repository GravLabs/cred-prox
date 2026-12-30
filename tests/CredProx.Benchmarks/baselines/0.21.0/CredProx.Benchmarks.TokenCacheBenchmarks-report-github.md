```

BenchmarkDotNet v0.15.8, Linux Ubuntu 26.04.1 LTS (Resolute Raccoon)
Intel Core i9-10900KF CPU 3.70GHz (Max: 4.00GHz), 1 CPU, 20 logical and 10 physical cores
.NET SDK 11.0.101
  [Host]     : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3
  Job-WDNCLO : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v3

IterationCount=15  IterationTime=250ms  LaunchCount=1  
WarmupCount=5  

```
| Method       | Mean            | Error        | StdDev       | Ratio     | RatioSD | Allocated | Alloc Ratio |
|------------- |----------------:|-------------:|-------------:|----------:|--------:|----------:|------------:|
| CacheHit     |        72.06 ns |     4.206 ns |     3.729 ns |      1.00 |    0.07 |         - |          NA |
| SingleFlight | 1,133,002.06 ns | 9,217.157 ns | 8,170.769 ns | 15,760.40 |  759.30 |   23460 B |          NA |
