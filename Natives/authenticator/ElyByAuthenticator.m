#import "AFNetworking.h"
#import "ElyByAuthenticator.h"
#import "../ios_uikit_bridge.h"
#import "../utils.h"
#import <CommonCrypto/CommonDigest.h>

// Метаданные последней сборки authlib-injector (version, download_url, checksums.sha256)
#define AUTHLIB_INJECTOR_LATEST_URL @"https://authlib-injector.yushi.moe/artifact/latest.json"
#define AUTHLIB_INJECTOR_FILE @"authlib-injector.jar"
#define ELYBY_API_ROOT @"https://authserver.ely.by"

static NSString* sha256Hex(NSData *data) {
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(data.bytes, (CC_LONG)data.length, digest);
    NSMutableString *hex = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        [hex appendFormat:@"%02x", digest[i]];
    }
    return hex;
}

// Функция-помощник для создания NSError
static NSError* createError(NSString *message, NSInteger code) {
    return [NSError errorWithDomain:@"ElyByAuthenticator" 
                            code:code 
                        userInfo:@{NSLocalizedDescriptionKey: message}];
}

@implementation ElyByAuthenticator

- (NSString *)getAuthlibInjectorPath {
    NSString *path = [NSString stringWithFormat:@"%s/authlib-injector/%@", getenv("AME_HOME"), AUTHLIB_INJECTOR_FILE];
    return path;
}

- (BOOL)isAuthlibInjectorDownloaded {
    NSString *path = [self getAuthlibInjectorPath];
    return [[NSFileManager defaultManager] fileExistsAtPath:path];
}

- (void)fetchLatestAuthlibInjectorInfo:(void (^)(NSDictionary *info, NSError *error))completion {
    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:AUTHLIB_INJECTOR_LATEST_URL]
        cachePolicy:NSURLRequestReloadIgnoringLocalCacheData timeoutInterval:15];
    [[NSURLSession.sharedSession dataTaskWithRequest:request completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        NSInteger status = [response isKindOfClass:NSHTTPURLResponse.class] ? [(NSHTTPURLResponse *)response statusCode] : 200;
        if (!error && status != 200) {
            error = createError([NSString stringWithFormat:@"HTTP %ld", (long)status], status);
        }
        NSDictionary *info = nil;
        if (!error && data) {
            id json = [NSJSONSerialization JSONObjectWithData:data options:kNilOptions error:&error];
            info = [json isKindOfClass:NSDictionary.class] ? json : nil;
        }
        if (!error && ![info[@"download_url"] hasPrefix:@"https://"]) {
            error = createError(@"Invalid authlib-injector metadata", 1019);
        }
        completion(error ? nil : info, error);
    }] resume];
}

- (void)downloadAuthlibInjector:(NSDictionary *)info completion:(void (^)(BOOL success, NSError *error))completion {
    NSString *dirPath = [NSString stringWithFormat:@"%s/authlib-injector", getenv("AME_HOME")];
    NSError *dirError;
    [[NSFileManager defaultManager] createDirectoryAtPath:dirPath withIntermediateDirectories:YES attributes:nil error:&dirError];
    if (dirError) {
        completion(NO, dirError);
        return;
    }

    NSString *expectedSha = [info[@"checksums"][@"sha256"] lowercaseString];
    NSString *destPath = [self getAuthlibInjectorPath];
    [[NSURLSession.sharedSession downloadTaskWithURL:[NSURL URLWithString:info[@"download_url"]] completionHandler:^(NSURL *location, NSURLResponse *response, NSError *error) {
        NSInteger status = [response isKindOfClass:NSHTTPURLResponse.class] ? [(NSHTTPURLResponse *)response statusCode] : 200;
        if (!error && status != 200) {
            error = createError([NSString stringWithFormat:@"HTTP %ld", (long)status], status);
        }
        NSData *data = error ? nil : [NSData dataWithContentsOfURL:location];
        if (!error && data.length == 0) {
            error = createError(@"Empty authlib-injector download", 1021);
        }
        if (!error && expectedSha.length > 0 && ![sha256Hex(data) isEqualToString:expectedSha]) {
            error = createError(@"authlib-injector checksum mismatch", 1022);
        }
        if (!error) {
            [data writeToFile:destPath options:NSDataWritingAtomic error:&error];
        }
        completion(error == nil, error);
    }] resume];
}

- (void)ensureAuthlibInjectorWithCompletion:(void (^)(BOOL success, NSError *error))completion {
    BOOL hasLocal = [self isAuthlibInjectorDownloaded];
    void (^fail)(NSError *) = ^(NSError *error) {
        NSLog(@"[ElyByAuthenticator] Failed to update authlib-injector: %@", error.localizedDescription);
        if (hasLocal) {
            NSLog(@"[ElyByAuthenticator] Using previously downloaded authlib-injector");
            completion(YES, nil);
            return;
        }
        NSString *errorMessage = [NSString stringWithFormat:@"Не удалось загрузить authlib-injector для Ely.by авторизации: %@", error.localizedDescription];
        completion(NO, createError(errorMessage, 1001));
    };

    [self fetchLatestAuthlibInjectorInfo:^(NSDictionary *info, NSError *error) {
        if (!info) {
            fail(error);
            return;
        }
        NSString *expectedSha = [info[@"checksums"][@"sha256"] lowercaseString];
        NSData *local = hasLocal ? [NSData dataWithContentsOfFile:[self getAuthlibInjectorPath]] : nil;
        if (local && expectedSha.length > 0 && [sha256Hex(local) isEqualToString:expectedSha]) {
            NSLog(@"[ElyByAuthenticator] authlib-injector %@ is up to date", info[@"version"]);
            completion(YES, nil);
            return;
        }
        NSLog(@"[ElyByAuthenticator] Downloading authlib-injector %@ from %@", info[@"version"], info[@"download_url"]);
        [self downloadAuthlibInjector:info completion:^(BOOL success, NSError *error) {
            if (success) {
                NSLog(@"[ElyByAuthenticator] Successfully downloaded authlib-injector %@", info[@"version"]);
                completion(YES, nil);
            } else {
                fail(error);
            }
        }];
    }];
}

// Метод для получения аргументов JVM для authlib-injector
- (NSArray *)getJvmArgsForAuthlib {
    NSString *injectorPath = [self getAuthlibInjectorPath];
    
    // Проверяем существование файла
    if (![[NSFileManager defaultManager] fileExistsAtPath:injectorPath]) {
        NSLog(@"[ElyByAuthenticator] Warning: authlib-injector file not found at %@", injectorPath);
        return @[];
    }
    
    NSString *jvmArg = [NSString stringWithFormat:@"-javaagent:%@=%@", injectorPath, ELYBY_API_ROOT];
    return @[jvmArg, @"-Dauthlibinjector.side=client"];
}

// Метод для обработки повторной попытки входа с двухфакторной аутентификацией
- (void)loginWithTwoFactorToken:(NSString *)token callback:(Callback)callback {
    NSString *username = self.authData[@"input"];
    NSString *password = self.authData[@"password"];
    
    if (username.length == 0 || password.length == 0) {
        NSError *error = createError(localize(@"login.error.fields.empty", nil), 1002);
        callback(error, NO);
        return;
    }
    
    // Добавляем токен двухфакторной аутентификации к паролю
    NSString *passwordWithToken = [NSString stringWithFormat:@"%@:%@", password, token];
    
    NSDictionary *data = @{
        @"username": username,
        @"password": passwordWithToken,
        @"clientToken": [[NSUUID UUID] UUIDString]
    };
    
    AFHTTPSessionManager *manager = AFHTTPSessionManager.manager;
    manager.requestSerializer = AFJSONRequestSerializer.serializer;
    
    [self sendAuthenticateRequest:data manager:manager callback:callback];
}

// Вспомогательный метод для отправки запроса аутентификации
- (void)sendAuthenticateRequest:(NSDictionary *)data manager:(AFHTTPSessionManager *)manager callback:(Callback)callback {
    NSString *authURL = [NSString stringWithFormat:@"%@/auth/authenticate", ELYBY_API_ROOT];
    
    NSLog(@"[ElyByAuthenticator] Sending authentication request to %@", authURL);
    
    [manager POST:authURL parameters:data headers:nil progress:nil success:^(NSURLSessionDataTask *task, NSDictionary *response) {
        @try {
            NSLog(@"[ElyByAuthenticator] Authentication success response received");
            
            // Обработка успешного ответа
            if (![response isKindOfClass:[NSDictionary class]]) {
                NSError *error = createError(localize(@"login.error.invalid_response", @"Invalid server response"), 1003);
                callback(error, NO);
                return;
            }
            
            if (!response[@"accessToken"] || !response[@"clientToken"] || !response[@"selectedProfile"]) {
                NSError *error = createError(localize(@"login.error.invalid_response", @"Invalid server response"), 1004);
                callback(error, NO);
                return;
            }
            
            self.authData[@"accessToken"] = response[@"accessToken"];
            self.authData[@"clientToken"] = response[@"clientToken"];
            self.authData[@"username"] = response[@"selectedProfile"][@"name"];
            self.authData[@"uuid"] = response[@"selectedProfile"][@"id"];
            self.authData[@"profileId"] = response[@"selectedProfile"][@"id"];
            
            // Сохраняем информацию для authlib-injector
            self.authData[@"authserver"] = ELYBY_API_ROOT;
            
            // Форматирование UUID с дефисами
            NSString *uuid = response[@"selectedProfile"][@"id"];
            if (uuid.length == 32) { // Если UUID без дефисов
                self.authData[@"profileId"] = [NSString stringWithFormat:@"%@-%@-%@-%@-%@",
                    [uuid substringWithRange:NSMakeRange(0, 8)],
                    [uuid substringWithRange:NSMakeRange(8, 4)],
                    [uuid substringWithRange:NSMakeRange(12, 4)],
                    [uuid substringWithRange:NSMakeRange(16, 4)],
                    [uuid substringWithRange:NSMakeRange(20, 12)]
                ];
            }
            
            // Установка URL аватара
            self.authData[@"profilePicURL"] = [NSString stringWithFormat:@"https://skin.ely.by/helm/%@/120", self.authData[@"profileId"]];
            
            // Время истечения токена (24 часа)
            self.authData[@"expiresAt"] = @((long)[NSDate.date timeIntervalSince1970] + 86400);
            
            // Сохраняем изменения
            callback(nil, [self saveChanges]);
        } @catch (NSException *exception) {
            NSLog(@"[ElyByAuthenticator] Exception in login success: %@", exception);
            NSError *error = createError([NSString stringWithFormat:@"Error: %@", exception.reason], 1005);
            callback(error, NO);
        }
    } failure:^(NSURLSessionDataTask *task, NSError *error) {
        NSLog(@"[ElyByAuthenticator] Authentication failed: %@", error);
        
        NSData *errorData = error.userInfo[AFNetworkingOperationFailingURLResponseDataErrorKey];
        NSHTTPURLResponse *response = error.userInfo[AFNetworkingOperationFailingURLResponseErrorKey];
        
        if (errorData) {
            @try {
                // Логируем содержимое errorData для диагностики
                NSString *rawErrorStr = [[NSString alloc] initWithData:errorData encoding:NSUTF8StringEncoding];
                NSLog(@"[ElyByAuthenticator] Raw error data: %@", rawErrorStr);
                
                NSDictionary *errorDict = [NSJSONSerialization JSONObjectWithData:errorData options:kNilOptions error:nil];
                NSLog(@"[ElyByAuthenticator] Error dictionary: %@", errorDict);
                
                // Проверка на двухфакторную аутентификацию (код 401 + определенное сообщение об ошибке)
                if (response.statusCode == 401 && 
                    [errorDict[@"error"] isEqualToString:@"ForbiddenOperationException"] &&
                    [errorDict[@"errorMessage"] isEqualToString:@"Account protected with two factor auth."]) {
                    
                    NSLog(@"[ElyByAuthenticator] Two-factor authentication required");
                    
                    // Запрашиваем TOTP-код через UI
                    UIAlertController *alert = [UIAlertController 
                        alertControllerWithTitle:localize(@"login.ely.2fa.title", @"Two-Factor Authentication")
                        message:localize(@"login.ely.2fa.message", @"Please enter your two-factor authentication code")
                        preferredStyle:UIAlertControllerStyleAlert];
                    
                    [alert addTextFieldWithConfigurationHandler:^(UITextField *textField) {
                        textField.placeholder = localize(@"login.ely.2fa.code", @"Authentication code");
                        textField.keyboardType = UIKeyboardTypeNumberPad;
                    }];
                    
                    UIAlertAction *okAction = [UIAlertAction 
                        actionWithTitle:localize(@"OK", @"OK") 
                        style:UIAlertActionStyleDefault 
                        handler:^(UIAlertAction *action) {
                            NSString *code = alert.textFields.firstObject.text;
                            if (code.length > 0) {
                                [self loginWithTwoFactorToken:code callback:callback];
                            } else {
                                NSError *codeError = createError(localize(@"login.ely.2fa.empty", @"Authentication code cannot be empty"), 1006);
                                callback(codeError, NO);
                            }
                        }];
                    
                    UIAlertAction *cancelAction = [UIAlertAction 
                        actionWithTitle:localize(@"Cancel", @"Cancel") 
                        style:UIAlertActionStyleCancel 
                        handler:^(UIAlertAction *action) {
                            NSError *cancelError = createError(localize(@"login.cancelled", @"Login cancelled"), 1007);
                            callback(cancelError, NO);
                        }];
                    
                    [alert addAction:okAction];
                    [alert addAction:cancelAction];
                    
                    // Получаем ViewController для отображения алерта
                    UIViewController *rootVC = [UIApplication sharedApplication].keyWindow.rootViewController;
                    if (rootVC) {
                        [rootVC presentViewController:alert animated:YES completion:nil];
                    } else {
                        NSLog(@"[ElyByAuthenticator] Error: Could not find root view controller to present 2FA alert");
                        NSError *viewError = createError(@"Internal error: Could not present 2FA dialog", 1008);
                        callback(viewError, NO);
                    }
                    return;
                } else if (response.statusCode == 401 && [errorDict[@"error"] isEqualToString:@"ForbiddenOperationException"]) {
                    // Проверяем конкретную ошибку для неправильных учетных данных
                    if ([errorDict[@"errorMessage"] isEqualToString:@"Invalid credentials. Invalid username or password."]) {
                        NSError *invalidCredentialsError = createError(localize(@"login.error.invalid_credentials", @"Invalid username or password"), 1020);
                        callback(invalidCredentialsError, NO);
                        return;
                    }
                }
                
                NSString *errorMessage = errorDict[@"errorMessage"] ?: error.localizedDescription;
                NSError *customError = createError(errorMessage, 1009);
                callback(customError, NO);
            } @catch (NSException *exception) {
                NSLog(@"[ElyByAuthenticator] Exception while processing error: %@", exception);
                NSError *exceptionError = createError(error.localizedDescription, 1010);
                callback(exceptionError, NO);
            }
        } else {
            NSError *networkError = createError(error.localizedDescription, 1011);
            callback(networkError, NO);
        }
    }];
}

- (void)loginWithCallback:(Callback)callback {
    // Сначала проверяем/скачиваем authlib-injector
    [self ensureAuthlibInjectorWithCompletion:^(BOOL success, NSError *error) {
        if (!success) {
            callback(error, NO);
            return;
        }
        
        // Продолжаем процесс авторизации
        callback(createError(localize(@"login.ely.progress.auth", nil), 0), YES);
        
        NSString *username = self.authData[@"input"];
        NSString *password = self.authData[@"password"];
        
        if (username.length == 0 || password.length == 0) {
            NSError *fieldsError = createError(localize(@"login.error.fields.empty", nil), 1002);
            callback(fieldsError, NO);
            return;
        }
        
        NSDictionary *data = @{
            @"username": username,
            @"password": password,
            @"clientToken": [[NSUUID UUID] UUIDString]
        };
        
        AFHTTPSessionManager *manager = AFHTTPSessionManager.manager;
        manager.requestSerializer = AFJSONRequestSerializer.serializer;
        
        [self sendAuthenticateRequest:data manager:manager callback:callback];
    }];
}

- (void)refreshTokenWithCallback:(Callback)callback {
    // Сначала проверяем/скачиваем authlib-injector
    [self ensureAuthlibInjectorWithCompletion:^(BOOL success, NSError *error) {
        if (!success) {
            callback(error, NO);
            return;
        }
        
        callback(createError(localize(@"login.ely.progress.refresh", nil), 0), YES);
        
        NSString *accessToken = self.authData[@"accessToken"];
        NSString *clientToken = self.authData[@"clientToken"];
        
        if (accessToken.length == 0 || clientToken.length == 0) {
            NSError *tokenError = createError(localize(@"login.error.token_missing", @"Access token or client token is missing"), 1012);
            callback(tokenError, NO);
            return;
        }
        
        NSDictionary *data = @{
            @"accessToken": accessToken,
            @"clientToken": clientToken
        };
        
        AFHTTPSessionManager *manager = AFHTTPSessionManager.manager;
        manager.requestSerializer = AFJSONRequestSerializer.serializer;
        
        NSString *refreshURL = [NSString stringWithFormat:@"%@/auth/refresh", ELYBY_API_ROOT];
        
        [manager POST:refreshURL parameters:data headers:nil progress:nil success:^(NSURLSessionDataTask *task, NSDictionary *response) {
            @try {
                // Обновляем токены
                if (![response isKindOfClass:[NSDictionary class]] || !response[@"accessToken"] || !response[@"clientToken"]) {
                    NSError *invalidError = createError(localize(@"login.error.invalid_response", @"Invalid server response"), 1013);
                    callback(invalidError, NO);
                    return;
                }
                
                self.authData[@"accessToken"] = response[@"accessToken"];
                self.authData[@"clientToken"] = response[@"clientToken"];
                
                // Обновляем selectedProfile если оно есть
                if (response[@"selectedProfile"]) {
                    self.authData[@"username"] = response[@"selectedProfile"][@"name"];
                    self.authData[@"uuid"] = response[@"selectedProfile"][@"id"];
                }
                
                // Время истечения токена (24 часа)
                self.authData[@"expiresAt"] = @((long)[NSDate.date timeIntervalSince1970] + 86400);
                
                // Сохраняем изменения
                callback(nil, [self saveChanges]);
            } @catch (NSException *exception) {
                NSLog(@"[ElyByAuthenticator] Exception in refresh success: %@", exception);
                NSError *exceptionError = createError([NSString stringWithFormat:@"Error: %@", exception.reason], 1014);
                callback(exceptionError, NO);
            }
        } failure:^(NSURLSessionDataTask *task, NSError *error) {
            NSData *errorData = error.userInfo[AFNetworkingOperationFailingURLResponseDataErrorKey];
            if (errorData) {
                @try {
                    NSDictionary *errorDict = [NSJSONSerialization JSONObjectWithData:errorData options:kNilOptions error:nil];
                    
                    // Проверка на ошибку истекшего токена
                    if ([errorDict[@"error"] isEqualToString:@"ForbiddenOperationException"] && 
                        [errorDict[@"errorMessage"] isEqualToString:@"Token expired."]) {
                        NSError *expiredError = createError(localize(@"login.error.token_expired", @"Authentication token has expired, please log in again"), 1015);
                        callback(expiredError, NO);
                        return;
                    }
                    
                    NSString *errorMessage = errorDict[@"errorMessage"] ?: error.localizedDescription;
                    NSError *customError = createError(errorMessage, 1016);
                    callback(customError, NO);
                } @catch (NSException *exception) {
                    NSError *exceptionError = createError(error.localizedDescription, 1017);
                    callback(exceptionError, NO);
                }
            } else {
                NSError *networkError = createError(error.localizedDescription, 1018);
                callback(networkError, NO);
            }
        }];
    }];
}

@end 