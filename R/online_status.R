# Internal package environment holding singleton telemetry state
.online_status_env <- new.env(parent = emptyenv())

.reset_online_status_env <- function() {
	.online_status_env$initialized <- FALSE
	.online_status_env$enabled <- FALSE
	.online_status_env$endpoint_url <- ""
	.online_status_env$auth_token <- ""
	.online_status_env$service_account_path <- ""
	.online_status_env$oauth_cache <- list(token = NULL, expires_at = 0)
	.online_status_env$app_name <- "default_app"
	.online_status_env$method <- "PUT"
	.online_status_env$flush_interval_sec <- 60
	.online_status_env$max_queue <- 100L
	.online_status_env$use_async <- TRUE
	.online_status_env$http_sender <- NULL

	.online_status_env$custom_fields <- list()

	.online_status_env$instrument <- list(
		id = Sys.info()[["nodename"]] %||% "unknown-instrument",
		display_name = Sys.info()[["nodename"]] %||% "Unknown Instrument",
		color = "#3B82F6"
	)

	.online_status_env$app <- list(
		ui_mode = "Operator",
		program = NA_character_,
		app_started_at = .utc_now_iso(),
		versions = list()
	)

	.online_status_env$status <- list(
		name = "Idle",
		state = "IDLE",
		details = structure(list(), names = character(0))
	)

	.online_status_env$run <- NULL
	.online_status_env$event_queue <- list()
	.online_status_env$recent_runs <- list()

	.online_status_env$last_flush_time <- as.POSIXct(0, origin = "1970-01-01", tz = "UTC")
	.online_status_env$last_success_at <- NULL
	.online_status_env$last_error <- NULL
	.online_status_env$dirty <- FALSE
}

`%||%` <- function(x, y) {
	if (is.null(x) || (length(x) == 1L && is.atomic(x) && is.na(x))) y else x
}

.utc_now_iso <- function() {
	format(as.POSIXct(Sys.time(), tz = "UTC"), "%Y-%m-%dT%H:%M:%SZ")
}

.sanitize_id <- function(x) {
	val <- tolower(trimws(as.character(x %||% "")))
	val <- gsub("[^a-z0-9_-]+", "-", val)
	val <- gsub("^-+|-+$", "", val)
	if (!nzchar(val)) "unknown-instrument" else val
}

.sanitize_path <- function(x) {
	parts <- unlist(strsplit(as.character(x %||% ""), "/", fixed = TRUE))
	parts <- vapply(parts, function(p) {
		v <- tolower(trimws(p))
		v <- gsub("[^a-z0-9_-]+", "-", v)
		gsub("^-+|-+$", "", v)
	}, character(1L))
	parts <- parts[nzchar(parts)]
	if (length(parts) == 0L) "default_app" else paste(parts, collapse = "/")
}

.normalize_details <- function(details) {
	if (is.null(details) || length(details) == 0L) {
		return(structure(list(), names = character(0)))
	}
	as.list(details)
}

.base64url_encode <- function(raw_bytes) {
	b64 <- jsonlite::base64_enc(raw_bytes)
	b64 <- gsub("\n", "", b64, fixed = TRUE)
	b64 <- gsub("=+$", "", b64)
	chartr("+/", "-_", b64)
}

.create_sa_jwt <- function(sa, now_sec = as.numeric(Sys.time())) {
	header_json <- jsonlite::toJSON(list(alg = "RS256", typ = "JWT"), auto_unbox = TRUE)
	token_uri <- sa$token_uri %||% "https://oauth2.googleapis.com/token"
	iat <- floor(now_sec)
	claim_json <- jsonlite::toJSON(list(
		iss = sa$client_email,
		scope = "https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/firebase.database",
		aud = token_uri,
		iat = iat,
		exp = iat + 3600
	), auto_unbox = TRUE)

	signing_input <- paste0(
		.base64url_encode(charToRaw(as.character(header_json))),
		".",
		.base64url_encode(charToRaw(as.character(claim_json)))
	)
	key <- openssl::read_key(sa$private_key)
	sig <- openssl::signature_create(charToRaw(signing_input), hash = openssl::sha256, key = key)
	paste0(signing_input, ".", .base64url_encode(sig))
}

.get_service_account_token <- function(sa_path, token_fetcher = NULL) {
	sa_path <- trimws(as.character(sa_path %||% ""))
	if (!nzchar(sa_path) || !file.exists(sa_path)) return("")

	now_sec <- as.numeric(Sys.time())
	cache <- .online_status_env$oauth_cache
	if (!is.null(cache$token) && nzchar(cache$token) && (cache$expires_at - now_sec) > 120) {
		return(cache$token)
	}

	sa <- jsonlite::fromJSON(sa_path, simplifyVector = TRUE)
	jwt <- .create_sa_jwt(sa, now_sec = now_sec)
	token_uri <- sa$token_uri %||% "https://oauth2.googleapis.com/token"

	if (is.function(token_fetcher)) {
		parsed <- token_fetcher(token_uri, jwt)
	} else {
		h <- curl::new_handle()
		curl::handle_setheaders(h, "Content-Type" = "application/x-www-form-urlencoded")
		body <- paste0(
			"grant_type=", utils::URLencode("urn:ietf:params:oauth:grant-type:jwt-bearer", reserved = TRUE),
			"&assertion=", utils::URLencode(jwt, reserved = TRUE)
		)
		curl::handle_setopt(h, post = TRUE, postfields = body, connecttimeout = 2L, timeout = 3L)
		resp <- curl::curl_fetch_memory(token_uri, handle = h)
		if (resp$status_code < 200L || resp$status_code >= 300L) {
			stop(sprintf("OAuth2 token exchange failed (HTTP %d)", resp$status_code))
		}
		parsed <- jsonlite::fromJSON(rawToChar(resp$content), simplifyVector = TRUE)
	}

	tok <- as.character(parsed$access_token %||% "")
	exp_in <- as.numeric(parsed$expires_in %||% 3600)
	if (nzchar(tok)) {
		.online_status_env$oauth_cache <- list(token = tok, expires_at = now_sec + exp_in)
	}
	tok
}

.build_target_url <- function(endpoint_url, app_name, entity_id, auth_token = "", access_token = "") {
	base <- trimws(as.character(endpoint_url %||% ""))
	if (!nzchar(base)) return("")
	base <- sub("/+$", "", base)

	# Firebase RTDB convention: if URL ends with .json, use it as-is;
	# otherwise append /<app_name>/<entity_id>.json for Firebase or /<app_name>/<entity_id> for generic REST
	if (grepl("\\.json($|\\?)", base, ignore.case = TRUE)) {
		url <- base
	} else if (grepl("firebaseio\\.com|firebasedatabase\\.app", base, ignore.case = TRUE)) {
		encoded_app <- paste(vapply(strsplit(app_name, "/", fixed = TRUE)[[1L]], utils::URLencode, character(1L), reserved = TRUE), collapse = "/")
		url <- sprintf("%s/%s/%s.json",
					   base,
					   encoded_app,
					   utils::URLencode(entity_id, reserved = TRUE))
	} else {
		encoded_app <- paste(vapply(strsplit(app_name, "/", fixed = TRUE)[[1L]], utils::URLencode, character(1L), reserved = TRUE), collapse = "/")
		url <- sprintf("%s/%s/%s",
					   base,
					   encoded_app,
					   utils::URLencode(entity_id, reserved = TRUE))
	}

	acc <- trimws(as.character(access_token %||% ""))
	tok <- trimws(as.character(auth_token %||% ""))
	if (grepl("firebaseio\\.com|firebasedatabase\\.app", url, ignore.case = TRUE)) {
		if (nzchar(acc)) {
			sep <- if (grepl("\\?", url)) "&" else "?"
			url <- paste0(url, sep, "access_token=", utils::URLencode(acc, reserved = TRUE))
		} else if (nzchar(tok)) {
			sep <- if (grepl("\\?", url)) "&" else "?"
			url <- paste0(url, sep, "auth=", utils::URLencode(tok, reserved = TRUE))
		}
	}
	url
}

.default_http_sender <- function(url, method, json_body, auth_token = "") {
	h <- curl::new_handle()
	headers <- c("Content-Type" = "application/json", "Accept" = "application/json")
	tok <- trimws(as.character(auth_token %||% ""))
	if (nzchar(tok) && !grepl("firebaseio\\.com|firebasedatabase\\.app", url, ignore.case = TRUE)) {
		headers <- c(headers, "Authorization" = paste("Bearer", tok))
	}
	curl::handle_setheaders(h, .list = as.list(headers))
	curl::handle_setopt(
		h,
		customrequest = toupper(method),
		postfields = json_body,
		connecttimeout = 2L,
		timeout = 3L
	)
	resp <- curl::curl_fetch_memory(url, handle = h)
	list(status_code = resp$status_code, ok = resp$status_code >= 200L && resp$status_code < 300L)
}

.ensure_initialized <- function() {
	if (!isTRUE(.online_status_env$initialized)) {
		.reset_online_status_env()
		.online_status_env$initialized <- TRUE
	}
}

#' Initialize OnlineStatus telemetry
#'
#' @param endpoint_url Base URL for Firebase RTDB (e.g. `https://my-db.firebaseio.com`)
#'   or a compatible REST JSON endpoint.
#' @param auth_token Optional database secret or Bearer token.
#' @param instrument_id Unique instrument slug (auto-sanitized).
#' @param display_name Human-readable instrument name for dashboards.
#' @param color Hex color code (e.g. `"#3B82F6"`) for dashboard color-coding.
#' @param enabled Logical; if `FALSE`, status calls are recorded locally without HTTP requests.
#' @param method HTTP method (`"PUT"` or `"POST"`). Defaults to `"PUT"`.
#' @param flush_interval_sec Minimum seconds between non-urgent flushes (default `60`).
#' @param max_queue Maximum queued events retained while offline (default `100`).
#' @param use_async Logical; if `TRUE` and `future` is available, performs HTTP push asynchronously.
#' @param http_sender Optional custom sender function `(url, method, json_body, auth_token)` for testing.
#' @export
init_online_status <- function(endpoint_url = "",
                               auth_token = "",
                               service_account_path = "",
                               app_name = "instrument_dashboard",
                               instrument_id = Sys.info()[["nodename"]],
                               display_name = instrument_id,
                               color = "#3B82F6",
                               enabled = nzchar(trimws(as.character(endpoint_url %||% ""))),
                               method = "PUT",
                               flush_interval_sec = 60,
                               max_queue = 100L,
                               use_async = TRUE,
                               http_sender = NULL) {
	.reset_online_status_env()
	.online_status_env$initialized <- TRUE
	configure_online_status(
		endpoint_url = endpoint_url,
		auth_token = auth_token,
		service_account_path = service_account_path,
		app_name = app_name,
		instrument_id = instrument_id,
		display_name = display_name,
		color = color,
		enabled = enabled,
		method = method,
		flush_interval_sec = flush_interval_sec,
		max_queue = max_queue,
		use_async = use_async,
		http_sender = http_sender
	)
}

#' Update OnlineStatus configuration without clearing queued state
#'
#' @inheritParams init_online_status
#' @export
configure_online_status <- function(endpoint_url = NULL,
                                    auth_token = NULL,
                                    service_account_path = NULL,
                                    app_name = NULL,
                                    instrument_id = NULL,
                                    display_name = NULL,
                                    color = NULL,
                                    enabled = NULL,
                                    method = NULL,
                                    flush_interval_sec = NULL,
                                    max_queue = NULL,
                                    use_async = NULL,
                                    http_sender = NULL) {
	.ensure_initialized()
	if (!is.null(endpoint_url)) .online_status_env$endpoint_url <- trimws(as.character(endpoint_url))
	if (!is.null(auth_token)) .online_status_env$auth_token <- trimws(as.character(auth_token))
	if (!is.null(service_account_path)) {
		.online_status_env$service_account_path <- trimws(as.character(service_account_path))
		.online_status_env$oauth_cache <- list(token = NULL, expires_at = 0)
	}
	if (!is.null(app_name)) .online_status_env$app_name <- .sanitize_path(app_name)
	if (!is.null(instrument_id)) .online_status_env$instrument$id <- .sanitize_id(instrument_id)
	if (!is.null(display_name)) .online_status_env$instrument$display_name <- as.character(display_name)
	if (!is.null(color)) .online_status_env$instrument$color <- as.character(color)
	if (!is.null(enabled)) .online_status_env$enabled <- isTRUE(enabled) && nzchar(.online_status_env$endpoint_url)
	if (!is.null(method)) .online_status_env$method <- toupper(as.character(method))
	if (!is.null(flush_interval_sec)) .online_status_env$flush_interval_sec <- max(5, as.numeric(flush_interval_sec))
	if (!is.null(max_queue)) .online_status_env$max_queue <- max(1L, as.integer(max_queue))
	if (!is.null(use_async)) .online_status_env$use_async <- isTRUE(use_async)
	if (!is.null(http_sender)) .online_status_env$http_sender <- http_sender
	.online_status_env$dirty <- TRUE
	invisible(TRUE)
}

#' Update application-level context (UI mode, active program, package versions)
#'
#' @param ui_mode `"Operator"` or `"Superuser"`.
#' @param program Active program name (e.g. `"Program_Test.R"`).
#' @param versions Named list of package/repository versions.
#' @export
set_app_context <- function(ui_mode = NULL, program = NULL, versions = NULL) {
	.ensure_initialized()
	if (!is.null(ui_mode)) .online_status_env$app$ui_mode <- as.character(ui_mode)
	if (!is.null(program)) .online_status_env$app$program <- as.character(program)
	if (!is.null(versions)) .online_status_env$app$versions <- as.list(versions)
	.online_status_env$dirty <- TRUE
	invisible(TRUE)
}

#' Set current instrument status and append to the event queue
#'
#' @param name Freeform status label (e.g. `"Idle"`, `"Imaging"`, `"Ultrasonication"`, `"Run Complete"`).
#' @param state Normalized state enum (`"IDLE"`, `"RUNNING"`, `"RUN_COMPLETE"`, `"ABORTED"`, `"ERROR"`).
#' @param details Named list of freeform key-value pairs (e.g. `list("Current Frame" = 13, "Total Frames" = 40)`).
#' @param urgent Logical; if `TRUE`, flushes immediately rather than waiting for the 1-minute cadence.
#' @export
set_status <- function(name, state = "RUNNING", details = list(), urgent = FALSE) {
	.ensure_initialized()
	norm_details <- .normalize_details(details)
	.online_status_env$status <- list(
		name = as.character(name %||% "Unknown"),
		state = toupper(as.character(state %||% "RUNNING")),
		details = norm_details
	)

	evt <- list(
		ts = .utc_now_iso(),
		status_name = .online_status_env$status$name,
		state = .online_status_env$status$state,
		ui_mode = .online_status_env$app$ui_mode,
		details = norm_details
	)
	q <- .online_status_env$event_queue
	q[[length(q) + 1L]] <- evt
	max_q <- .online_status_env$max_queue
	if (length(q) > max_q) {
		q <- q[seq.int(length(q) - max_q + 1L, length(q))]
	}
	.online_status_env$event_queue <- q
	.online_status_env$dirty <- TRUE

	if (isTRUE(urgent)) {
		flush_status(force = TRUE)
	}
	invisible(TRUE)
}

#' Set active or most recent run context (run ID, assay, ETA, stage list)
#'
#' @param run_info Named list describing the run, or `NULL` to clear.
#' @export
set_run_context <- function(run_info = NULL) {
	.ensure_initialized()
	.online_status_env$run <- if (is.null(run_info)) NULL else as.list(run_info)
	.online_status_env$dirty <- TRUE
	invisible(TRUE)
}

#' Set recent completed/aborted runs summary list
#'
#' @param runs_list List of run summary objects (metadata only, no raw data/images).
#' @export
set_recent_runs <- function(runs_list = list()) {
	.ensure_initialized()
	.online_status_env$recent_runs <- as.list(runs_list %||% list())
	.online_status_env$dirty <- TRUE
	invisible(TRUE)
}

#' Set an arbitrary top-level JSON field on the telemetry payload
#'
#' Allows any application to extend the JSON schema with custom fields
#' without modifying OnlineStatus.
#'
#' @param key Top-level JSON key name.
#' @param value Any JSON-serializable R object (list, vector, scalar, or `NULL`).
#' @export
set_payload_field <- function(key, value) {
	.ensure_initialized()
	k <- trimws(as.character(key %||% ""))
	if (!nzchar(k)) return(invisible(FALSE))
	.online_status_env$custom_fields[[k]] <- value
	.online_status_env$dirty <- TRUE
	invisible(TRUE)
}

#' Merge multiple top-level JSON fields onto the telemetry payload
#'
#' @param fields Named list of key-value pairs to merge.
#' @export
update_payload <- function(fields = list()) {
	.ensure_initialized()
	if (length(fields) > 0L && !is.null(names(fields))) {
		for (k in names(fields)) {
			if (nzchar(trimws(k))) {
				.online_status_env$custom_fields[[k]] <- fields[[k]]
			}
		}
		.online_status_env$dirty <- TRUE
	}
	invisible(TRUE)
}

#' Build the full JSON-serializable telemetry payload
#'
#' @export
get_online_status_payload <- function() {
	.ensure_initialized()
	base <- list(
		instrument = .online_status_env$instrument,
		app = .online_status_env$app,
		status = .online_status_env$status,
		run = .online_status_env$run,
		event_queue = .online_status_env$event_queue,
		recent_runs = .online_status_env$recent_runs,
		last_updated = .utc_now_iso()
	)
	if (length(.online_status_env$custom_fields) > 0L) {
		base <- utils::modifyList(base, .online_status_env$custom_fields, keep.null = TRUE)
	}
	base
}

#' Inspect internal OnlineStatus state (for diagnostics/UI)
#'
#' @export
get_online_status_state <- function() {
	.ensure_initialized()
	list(
		enabled = .online_status_env$enabled,
		instrument_id = .online_status_env$instrument$id,
		queue_length = length(.online_status_env$event_queue),
		last_success_at = .online_status_env$last_success_at,
		last_error = .online_status_env$last_error
	)
}

#' Flush queued status and current snapshot to the configured endpoint
#'
#' @param force Logical; if `TRUE`, ignores `flush_interval_sec` throttling.
#' @return Logical indicating whether a flush was dispatched (invisibly).
#' @export
flush_status <- function(force = FALSE) {
	.ensure_initialized()
	if (!isTRUE(.online_status_env$enabled)) {
		return(invisible(FALSE))
	}

	now <- Sys.time()
	elapsed <- as.numeric(difftime(now, .online_status_env$last_flush_time, units = "secs"))
	if (!isTRUE(force) && elapsed < .online_status_env$flush_interval_sec) {
		return(invisible(FALSE))
	}

	access_token <- ""
	if (nzchar(.online_status_env$service_account_path)) {
		access_token <- tryCatch(
			.get_service_account_token(.online_status_env$service_account_path),
			error = function(e) {
				.online_status_env$last_error <- conditionMessage(e)
				""
			}
		)
	}

	target_url <- .build_target_url(
		.online_status_env$endpoint_url,
		.online_status_env$app_name,
		.online_status_env$instrument$id,
		.online_status_env$auth_token,
		access_token = access_token
	)
	if (!nzchar(target_url)) {
		return(invisible(FALSE))
	}

	payload <- get_online_status_payload()
	json_body <- tryCatch(
		jsonlite::toJSON(payload, auto_unbox = TRUE, null = "null"),
		error = function(e) {
			.online_status_env$last_error <- conditionMessage(e)
			NULL
		}
	)
	if (is.null(json_body)) {
		return(invisible(FALSE))
	}

	.online_status_env$last_flush_time <- now
	# Snapshot queue size so only flushed events are cleared on synchronous success
	flushed_count <- length(.online_status_env$event_queue)
	method <- .online_status_env$method
	auth_token <- .online_status_env$auth_token
	sender <- .online_status_env$http_sender %||% .default_http_sender

	dispatch_fn <- function() {
		sender(target_url, method, as.character(json_body), auth_token)
	}

	if (isTRUE(.online_status_env$use_async) && requireNamespace("future", quietly = TRUE)) {
		# Optimistically clear flushed events; network errors are non-fatal by design
		.online_status_env$event_queue <- list()
		.online_status_env$dirty <- FALSE
		tryCatch({
			future::future({
				tryCatch(dispatch_fn(), error = function(e) list(ok = FALSE, error = conditionMessage(e)))
			}, seed = TRUE)
			.online_status_env$last_success_at <- .utc_now_iso()
			.online_status_env$last_error <- NULL
		}, error = function(e) {
			.online_status_env$last_error <- conditionMessage(e)
		})
		return(invisible(TRUE))
	}

	res <- tryCatch(
		dispatch_fn(),
		error = function(e) {
			.online_status_env$last_error <- conditionMessage(e)
			list(ok = FALSE)
		}
	)
	if (isTRUE(res$ok)) {
		if (flushed_count > 0L && length(.online_status_env$event_queue) >= flushed_count) {
			.online_status_env$event_queue <- .online_status_env$event_queue[-seq_len(flushed_count)]
		}
		.online_status_env$dirty <- FALSE
		.online_status_env$last_success_at <- .utc_now_iso()
		.online_status_env$last_error <- NULL
		return(invisible(TRUE))
	}

	invisible(FALSE)
}
